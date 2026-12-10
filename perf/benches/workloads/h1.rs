//! W1 and W2: h1-proto reads a head, and writes the same head back.
//!
//! Three heads, committed under `perf/fixtures/h1/`: a browser's navigation `GET` (658 bytes on
//! the wire, 14 field lines), an API request that came through a CDN and two proxies (4096 bytes,
//! 40 field lines), and an origin's `200` response (471 bytes, 12 field lines). A row's `n` is how
//! many of its head's field lines it keeps, in order, so `hi` is the whole head and `lo` its first
//! half. `Host` is the first field of both requests and `Content-Length` the third of the response,
//! so both halves are heads h1-proto accepts and frames alike.
//!
//! # W1, reading
//!
//! A new connection is handed the head and yields its first item, and the region then walks every
//! field of the view, as a consumer that forwards or logs a head does. A server reads the two
//! requests. A client reads the response, and has to have written a request first, because
//! h1-proto pairs each response with the request it answers: that request, `GET /` with one `Host`
//! field, is written inside the region, the same on every response row and on both sides.
//!
//! # W2, writing
//!
//! A new connection writes the head back from the parts W1 read out of it: a client writes the two
//! requests through `open_request`, and a server writes the response through `send_response`. A
//! server owes a response only once it has read a request, so it reads the same minimal `GET /`
//! first, inside the region. Before the region, the head written is checked byte for byte against
//! the head read, so W1 and W2 read one head.
//!
//! A connection holds no buffer and is cheap to build, so every iteration starts a new one, and
//! nothing carries from one iteration into the next.

use std::hint::black_box;

use h1_proto::{BodyPlan, Client, Connection, General, Item, Server, StartLine, Target};

use super::Region;

const GET: &str = include_str!("../../fixtures/h1/get_browser.http");
const FIELDS: &str = include_str!("../../fixtures/h1/request_fields.http");
const RESPONSE: &str = include_str!("../../fixtures/h1/response.http");

/// The request a server reads before it may write a response.
const MINIMAL_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n";

pub(super) fn recv_get(n: usize, region: &mut Region<'_>) {
  recv_request(&cut_head(GET, n), region);
}

pub(super) fn recv_fields(n: usize, region: &mut Region<'_>) {
  recv_request(&cut_head(FIELDS, n), region);
}

pub(super) fn recv_response(n: usize, region: &mut Region<'_>) {
  let head = cut_head(RESPONSE, n);
  let mut scratch = vec![0u8; head.len() + 1024];
  assert!(read_response(&head, &mut scratch) > 0);
  region(&mut || {
    black_box(read_response(black_box(&head), &mut scratch));
  });
}

pub(super) fn send_get(n: usize, region: &mut Region<'_>) {
  send_request(&cut_head(GET, n), region);
}

pub(super) fn send_fields(n: usize, region: &mut Region<'_>) {
  send_request(&cut_head(FIELDS, n), region);
}

pub(super) fn send_response(n: usize, region: &mut Region<'_>) {
  let head = cut_head(RESPONSE, n);
  let mut scratch = vec![0u8; head.len() + 1024];
  let mut reader = Connection::<Client, General>::new();
  write_minimal_request(&mut reader, &mut scratch);
  let mut items = reader.handle(&head);
  let (code, reason, length, fields) = match items.next() {
    Ok(Some(Item::Head {
      view,
      line: StartLine::Status(status),
      ..
    })) => {
      let length = view
        .header("content-length")
        .and_then(|value| std::str::from_utf8(value).ok()?.parse::<u64>().ok())
        .expect("the perf response states its length");
      let fields: Vec<(&str, &[u8])> = view.headers().collect();
      (status.code, status.reason, length, fields)
    }
    other => panic!("a client reading the perf response head got {other:?}"),
  };
  let mut out = vec![0u8; head.len() + 1024];
  let written = write_response(code, reason, &fields, length, &mut out);
  assert_eq!(
    &out[..written],
    head.as_slice(),
    "h1-proto writes the perf response head back as it read it"
  );
  region(&mut || {
    black_box(write_response(
      black_box(code),
      reason,
      &fields,
      length,
      &mut out,
    ));
  });
}

fn recv_request(head: &[u8], region: &mut Region<'_>) {
  assert!(read_request(head) > 0);
  region(&mut || {
    black_box(read_request(black_box(head)));
  });
}

fn send_request(head: &[u8], region: &mut Region<'_>) {
  let mut reader = Connection::<Server, General>::new();
  let mut items = reader.handle(head);
  let (method, path, fields) = match items.next() {
    Ok(Some(Item::Head {
      view,
      line: StartLine::Request(request),
      ..
    })) => {
      let Target::Origin { path_and_query } = request.target else {
        panic!("the perf request heads are in origin form");
      };
      let fields: Vec<(&str, &[u8])> = view.headers().collect();
      (request.method, path_and_query, fields)
    }
    other => panic!("a server reading a perf request head got {other:?}"),
  };
  let mut out = vec![0u8; head.len() + 1024];
  let written = write_request(method, path, &fields, &mut out);
  assert_eq!(
    &out[..written],
    head,
    "h1-proto writes the perf request head back as it read it"
  );
  region(&mut || {
    black_box(write_request(black_box(method), path, &fields, &mut out));
  });
}

/// A server reads `head` and walks every field of it: the lengths it saw, summed.
fn read_request(head: &[u8]) -> usize {
  let mut conn = Connection::<Server, General>::new();
  let mut items = conn.handle(head);
  match items.next() {
    Ok(Some(Item::Head {
      view,
      line: StartLine::Request(request),
      ..
    })) => {
      let mut seen = request.method.len();
      for (name, value) in view.headers() {
        seen += name.len() + value.len();
      }
      seen
    }
    other => panic!("a server reading a perf request head got {other:?}"),
  }
}

/// A client writes the minimal request, then reads `head` and walks every field of it.
fn read_response(head: &[u8], scratch: &mut [u8]) -> usize {
  let mut conn = Connection::<Client, General>::new();
  write_minimal_request(&mut conn, scratch);
  let mut items = conn.handle(head);
  match items.next() {
    Ok(Some(Item::Head {
      view,
      line: StartLine::Status(status),
      ..
    })) => {
      let mut seen = usize::from(status.code) + status.reason.len();
      for (name, value) in view.headers() {
        seen += name.len() + value.len();
      }
      seen
    }
    other => panic!("a client reading the perf response head got {other:?}"),
  }
}

/// The request a client writes before it may read a response: `GET /`, one `Host` field.
fn write_minimal_request(conn: &mut Connection<Client, General>, scratch: &mut [u8]) {
  let host: &[(&str, &[u8])] = &[("Host", b"www.example.com".as_slice())];
  conn
    .open_request(
      "GET",
      &Target::Origin {
        path_and_query: "/",
      },
      host,
      BodyPlan::None,
      scratch,
    )
    .expect("h1-proto writes the perf client's request");
}

/// A client writes a request head with these parts: the bytes written.
fn write_request<'a>(
  method: &str,
  path: &str,
  fields: &[(&'a str, &'a [u8])],
  out: &mut [u8],
) -> usize {
  let mut conn = Connection::<Client, General>::new();
  conn
    .open_request(
      method,
      &Target::Origin {
        path_and_query: path,
      },
      fields,
      BodyPlan::None,
      out,
    )
    .expect("h1-proto writes the perf request head")
}

/// A server reads the minimal request, then writes a response head with these parts: the bytes
/// written.
fn write_response<'a>(
  code: u16,
  reason: &[u8],
  fields: &[(&'a str, &'a [u8])],
  length: u64,
  out: &mut [u8],
) -> usize {
  let mut conn = Connection::<Server, General>::new();
  {
    let mut items = conn.handle(MINIMAL_REQUEST);
    while items
      .next()
      .expect("the minimal request is one h1-proto reads")
      .is_some()
    {}
  }
  conn
    .send_response(code, reason, fields, BodyPlan::ContentLength(length), out)
    .expect("h1-proto writes the perf response head")
}

/// `fixture` cut to its start line and its first `fields` field lines, with CRLF line ends and the
/// empty line that ends a head.
fn cut_head(fixture: &str, fields: usize) -> Vec<u8> {
  let mut lines = fixture.lines();
  let start = lines
    .next()
    .expect("a head fixture opens with its start line");
  let field_lines: Vec<&str> = lines.take_while(|line| !line.is_empty()).collect();
  assert!(
    field_lines.len() >= fields,
    "the head fixture holds {} field lines, not {fields}",
    field_lines.len()
  );
  let mut head = Vec::with_capacity(fixture.len() + 2 * fields + 4);
  for line in std::iter::once(start).chain(field_lines[..fields].iter().copied()) {
    head.extend_from_slice(line.as_bytes());
    head.extend_from_slice(b"\r\n");
  }
  head.extend_from_slice(b"\r\n");
  head
}
