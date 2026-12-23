//! Minimal live TCP echo server driving `h1_proto::Connection<Server, General>`
//! for black-box HTTP/1.1 conformance testing (`h1spec` and wire smuggling probes).
#![forbid(unsafe_code)]

use std::{
  env,
  io::{ErrorKind, Read, Write},
  net::{Shutdown, TcpListener, TcpStream},
  thread,
  time::Duration,
};

use h1_proto::{
  BodyPlan, Connection, Error, General, Item, NO_TRAILERS, Server, StartLine, SuggestedStatus,
};

fn reason_for(status: SuggestedStatus) -> &'static [u8] {
  match status {
    SuggestedStatus::BadRequest => b"Bad Request",
    SuggestedStatus::ContentTooLarge => b"Content Too Large",
    SuggestedStatus::UriTooLong => b"URI Too Long",
    SuggestedStatus::FieldsTooLarge => b"Request Header Fields Too Large",
    SuggestedStatus::NotImplemented => b"Not Implemented",
    SuggestedStatus::VersionNotSupported => b"HTTP Version Not Supported",
    _ => b"Bad Request",
  }
}

/// Closing a socket with unread input resets the connection, which can destroy
/// the response still on its way, so the rest of the request is read first.
fn graceful_close(stream: &mut TcpStream) {
  let _ = stream.shutdown(Shutdown::Write);
  let _ = stream.set_read_timeout(Some(Duration::from_millis(200)));
  let mut drain = [0u8; 4096];
  let mut drained = 0usize;
  while drained < 65_536 {
    match stream.read(&mut drain) {
      Ok(0) => break,
      Ok(n) => drained += n,
      Err(err) if err.kind() == ErrorKind::Interrupted => continue,
      Err(_) => break,
    }
  }
}

fn handle_client(mut stream: TcpStream) {
  let _ = stream.set_nodelay(true);
  let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
  let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

  let mut conn = Connection::<Server, General>::new();
  let mut in_buf = Vec::<u8>::with_capacity(8192);
  let mut in_start = 0usize;
  let mut tmp = [0u8; 4096];

  let mut req_is_head = false;
  let mut req_body = Vec::<u8>::new();
  let mut expect_other = false;
  let mut expect_continue = false;
  let mut exchange_done = false;

  loop {
    let mut protocol_err: Option<SuggestedStatus> = None;
    let mut refused_err: Option<SuggestedStatus> = None;

    let consumed = {
      let mut items = conn.handle(&in_buf[in_start..]);
      loop {
        match items.next() {
          Ok(Some(Item::Head {
            line: StartLine::Request(req),
            ..
          })) => {
            req_is_head = req.method == "HEAD";
            req_body.clear();
            expect_other = false;
            expect_continue = false;
            exchange_done = false;
          }
          Ok(Some(Item::ExpectOther { .. })) => {
            expect_other = true;
          }
          Ok(Some(Item::ExpectContinue { .. })) => {
            expect_continue = true;
          }
          Ok(Some(Item::BodyChunk { data, .. })) => {
            req_body.extend_from_slice(data);
          }
          Ok(Some(Item::Trailer { .. })) => {}
          Ok(Some(Item::ExchangeComplete { .. })) => {
            exchange_done = true;
          }
          Ok(Some(_)) => {}
          Ok(None) => break,
          Err(Error::Protocol(err)) => {
            protocol_err = Some(err.suggested_status());
            break;
          }
          Err(Error::Refused(refusal)) => {
            refused_err = Some(refusal.suggested_status());
            break;
          }
          Err(_) => return,
        }
      }
      items.consumed()
    };

    in_start += consumed;
    if in_start > 0 && (in_start == in_buf.len() || in_start >= 4096) {
      in_buf.drain(..in_start);
      in_start = 0;
    }

    while conn.poll_event().is_some() {}

    if let Some(status) = protocol_err {
      let mut out = [0u8; 512];
      let empty: &[(&str, &[u8])] = &[];
      if let Ok(n) = conn.send_error_response(status.code(), reason_for(status), empty, &mut out) {
        let _ = stream.write_all(&out[..n]);
      }
      graceful_close(&mut stream);
      return;
    }

    if let Some(status) = refused_err {
      let mut out = [0u8; 512];
      let hdrs: &[(&str, &[u8])] = &[("Connection", b"close"), ("Content-Length", b"0")];
      if let Ok(n) = conn.send_response(
        status.code(),
        reason_for(status),
        hdrs,
        BodyPlan::None,
        &mut out,
      ) {
        let _ = stream.write_all(&out[..n]);
      }
      graceful_close(&mut stream);
      return;
    }

    if expect_other {
      let mut out = [0u8; 512];
      let hdrs: &[(&str, &[u8])] = &[("Connection", b"close"), ("Content-Length", b"0")];
      if let Ok(n) = conn.send_response(417, b"Expectation Failed", hdrs, BodyPlan::None, &mut out)
      {
        let _ = stream.write_all(&out[..n]);
      }
      graceful_close(&mut stream);
      return;
    }

    if expect_continue && !exchange_done {
      let mut out = [0u8; 128];
      let empty: &[(&str, &[u8])] = &[];
      if let Ok(n) = conn.send_interim(100, empty, &mut out)
        && stream.write_all(&out[..n]).is_err()
      {
        return;
      }
      expect_continue = false;
    }

    if exchange_done && conn.is_awaiting_send() {
      let len_text = req_body.len().to_string();
      let hdrs: &[(&str, &[u8])] = &[("Content-Length", len_text.as_bytes())];
      let mut out = vec![0u8; req_body.len() + 512];
      let total = if req_is_head || req_body.is_empty() {
        match conn.send_response(200, b"OK", hdrs, BodyPlan::None, &mut out) {
          Ok(n) => n,
          Err(_) => return,
        }
      } else {
        let n1 = match conn.send_response(
          200,
          b"OK",
          hdrs,
          BodyPlan::ContentLength(req_body.len() as u64),
          &mut out,
        ) {
          Ok(n) => n,
          Err(_) => return,
        };
        let n2 = match conn.send_body(&req_body, &mut out[n1..]) {
          Ok(n) => n,
          Err(_) => return,
        };
        let n3 = match conn.finish_body(NO_TRAILERS, &mut out[n1 + n2..]) {
          Ok(n) => n,
          Err(_) => return,
        };
        n1 + n2 + n3
      };

      if stream.write_all(&out[..total]).is_err() {
        return;
      }
      req_body.clear();
      exchange_done = false;
      expect_continue = false;

      if !conn.wants_read() {
        graceful_close(&mut stream);
        return;
      }
      if in_start < in_buf.len() {
        continue;
      }
    }

    if !conn.wants_read() {
      graceful_close(&mut stream);
      return;
    }

    match stream.read(&mut tmp) {
      Ok(0) => {
        let _ = conn.handle_eof();
        return;
      }
      Ok(n) => {
        in_buf.extend_from_slice(&tmp[..n]);
      }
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
  let listener = TcpListener::bind(&addr).expect("bind h1-conformance-server listener");
  eprintln!("h1-conformance-server listening on http://{addr}");

  for stream in listener.incoming().flatten() {
    thread::spawn(move || handle_client(stream));
  }
}
