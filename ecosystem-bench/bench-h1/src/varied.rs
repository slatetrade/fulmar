//! Every contender of `head_parse_walk` that lives in this binary, on heads that vary. Each parses
//! and walks as its fixed row does.

use std::{ffi::c_char, ptr};

use bench_common::{
  BenchCase,
  fixtures::{RequestOracle, ResponseOracle},
  notes,
  varied::{self, Contender, Shape},
};
use h1_proto::{
  Client, Connection, General, HeaderSlots, Item, ParseOptions, Server, StartLine,
  parse_request_head_into, parse_response_head_into,
};
use picohttpparser_sys::phr_header;

use super::{target_bytes, verify_ordered_headers, write_minimal_client_req};

/// As many slots as every fixed row has.
const SLOTS: usize = 64;

fn fulmar(
  implementation: &'static str,
  fulmar_variant: &'static str,
  scope_note: &'static str,
) -> Contender {
  Contender {
    id: "fulmar",
    implementation,
    fulmar_variant,
    scope_note,
  }
}

fn other(id: &'static str, implementation: &'static str, scope_note: &'static str) -> Contender {
  Contender {
    id,
    implementation,
    fulmar_variant: "",
    scope_note,
  }
}

fn verify_request<'a>(
  head: &[u8],
  end: usize,
  method: &[u8],
  target: &[u8],
  fields: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<(), String> {
  let oracle = RequestOracle::from_wire(head.to_vec());
  if end != head.len() || method != oracle.method.as_bytes() || target != oracle.target.as_bytes() {
    return Err(String::from("request line mismatch"));
  }
  verify_ordered_headers(oracle.headers.len(), oracle.ordered_hash, fields)
}

fn verify_response<'a>(
  head: &[u8],
  end: usize,
  status: u16,
  reason: &[u8],
  fields: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<(), String> {
  let oracle = ResponseOracle::from_wire(head.to_vec());
  if end != head.len() || status != oracle.status || reason != oracle.reason.as_bytes() {
    return Err(String::from("status line mismatch"));
  }
  verify_ordered_headers(oracle.headers.len(), oracle.ordered_hash, fields)
}

pub(crate) fn cases() -> Vec<BenchCase> {
  let mut out = Vec::new();
  for shape in varied::requests() {
    request_cases(&shape, &mut out);
  }
  response_cases(&varied::responses(), &mut out);
  out
}

fn request_cases(shape: &Shape, out: &mut Vec<BenchCase>) {
  out.push(varied::floor(shape));

  let mut slots = HeaderSlots::<SLOTS>::new();
  out.push(varied::case(
    shape,
    fulmar(
      "h1-proto HeaderSlots Strict (memspan)",
      "memspan_strict",
      notes::FULMAR_REQUEST,
    ),
    |head| {
      let mut slots = HeaderSlots::<SLOTS>::new();
      let parsed = parse_request_head_into(head, &mut slots, ParseOptions::strict())
        .map_err(|e| format!("err: {e:?}"))?
        .ok_or("incomplete")?;
      let line = parsed.request_line();
      verify_request(
        head,
        parsed.consumed(),
        line.method.as_bytes(),
        target_bytes(line.target),
        parsed.headers().map(|f| (f.name_bytes(), f.value())),
      )
    },
    move |head| {
      let parsed = parse_request_head_into(head, &mut slots, ParseOptions::strict())
        .expect("slots strict")
        .expect("complete");
      let line = parsed.request_line();
      let mut acc = parsed.consumed() as u64
        + line.method.len() as u64
        + target_bytes(line.target).len() as u64;
      for f in parsed.headers() {
        acc = acc.wrapping_add(f.name_bytes().len() as u64 + f.value().len() as u64);
      }
      acc
    },
  ));

  out.push(varied::case(
    shape,
    fulmar(
      "h1-proto Connection::handle + walk (memspan)",
      "memspan_conn_walk",
      notes::FULMAR_CONNECTION_REQUEST,
    ),
    |head| {
      let mut connection = Connection::<Server, General>::new();
      let mut items = connection.handle(head);
      match items.next() {
        Ok(Some(Item::Head {
          view,
          line: StartLine::Request(line),
          ..
        })) => verify_request(
          head,
          items.consumed(),
          line.method.as_bytes(),
          target_bytes(line.target),
          view.headers().map(|(k, v)| (k.as_bytes(), v)),
        ),
        other => Err(format!("unexpected item: {other:?}")),
      }
    },
    |head| {
      let mut connection = Connection::<Server, General>::new();
      let mut items = connection.handle(head);
      match items.next() {
        Ok(Some(Item::Head {
          view,
          line: StartLine::Request(line),
          ..
        })) => {
          let mut acc = line.method.len() as u64 + target_bytes(line.target).len() as u64;
          for (k, v) in view.headers() {
            acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
          }
          acc
        }
        other => panic!("conn walk failed: {other:?}"),
      }
    },
  ));

  let mut slots = HeaderSlots::<SLOTS>::new();
  out.push(varied::case(
    shape,
    fulmar(
      "h1-proto Connection::handle_into + walk (memspan)",
      "memspan_conn_walk_into",
      notes::FULMAR_CONNECTION_REQUEST,
    ),
    |head| {
      let mut slots = HeaderSlots::<SLOTS>::new();
      let mut connection = Connection::<Server, General>::new();
      let mut items = connection.handle_into(head, &mut slots);
      match items.next() {
        Ok(Some(Item::Head {
          view,
          line: StartLine::Request(line),
          ..
        })) => verify_request(
          head,
          items.consumed(),
          line.method.as_bytes(),
          target_bytes(line.target),
          view.headers().map(|(k, v)| (k.as_bytes(), v)),
        ),
        other => Err(format!("unexpected item: {other:?}")),
      }
    },
    move |head| {
      let mut connection = Connection::<Server, General>::new();
      let mut items = connection.handle_into(head, &mut slots);
      match items.next() {
        Ok(Some(Item::Head {
          view,
          line: StartLine::Request(line),
          ..
        })) => {
          let mut acc = line.method.len() as u64 + target_bytes(line.target).len() as u64;
          for (k, v) in view.headers() {
            acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
          }
          acc
        }
        other => panic!("conn walk failed: {other:?}"),
      }
    },
  ));

  // The same for a caller that takes the method and the target as bytes.
  let mut slots = HeaderSlots::<SLOTS>::new();
  out.push(varied::case(
    shape,
    fulmar(
      "h1-proto HeaderSlots Strict, bytes (memspan)",
      "memspan_strict_bytes",
      notes::FULMAR_REQUEST,
    ),
    |head| {
      let mut slots = HeaderSlots::<SLOTS>::new();
      let parsed = parse_request_head_into(head, &mut slots, ParseOptions::strict())
        .map_err(|e| format!("err: {e:?}"))?
        .ok_or("incomplete")?;
      verify_request(
        head,
        parsed.consumed(),
        parsed.method_bytes(),
        parsed.target_bytes(),
        parsed.headers().map(|f| (f.name_bytes(), f.value())),
      )
    },
    move |head| {
      let parsed = parse_request_head_into(head, &mut slots, ParseOptions::strict())
        .expect("slots strict")
        .expect("complete");
      let mut acc = parsed.consumed() as u64
        + parsed.method_bytes().len() as u64
        + parsed.target_bytes().len() as u64;
      for f in parsed.headers() {
        acc = acc.wrapping_add(f.name_bytes().len() as u64 + f.value().len() as u64);
      }
      acc
    },
  ));

  let mut fields: Vec<verilith_http::Header> = Vec::with_capacity(SLOTS);
  out.push(varied::case(
    shape,
    other(
      "verilith-http",
      "verilith-http parse_request + walk",
      notes::VERILITH_REQUEST,
    ),
    |head| {
      let mut fields = Vec::with_capacity(SLOTS);
      match verilith_http::parse_request(head, &mut fields) {
        Ok(verilith_http::Status::Complete(r)) => {
          verify_request(head, r.head_len, r.method(), r.target(), r.headers(&fields))
        }
        other => Err(format!("verilith req failed: {other:?}")),
      }
    },
    move |head| {
      let parsed = match verilith_http::parse_request(head, &mut fields) {
        Ok(verilith_http::Status::Complete(r)) => r,
        other => panic!("verilith req parse failed: {other:?}"),
      };
      let mut acc =
        parsed.head_len as u64 + parsed.method().len() as u64 + parsed.target().len() as u64;
      for (k, v) in parsed.headers(&fields) {
        acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
      }
      acc
    },
  ));

  let mut fields: Vec<thhp::HeaderField<'static>> = Vec::with_capacity(SLOTS);
  out.push(varied::case(
    shape,
    other("thhp", "thhp Request::parse + walk", notes::THHP),
    |head| {
      let mut fields: Vec<thhp::HeaderField<'_>> = Vec::with_capacity(SLOTS);
      match thhp::Request::parse(head, &mut fields) {
        Ok(thhp::Complete((r, end))) => verify_request(
          head,
          end,
          r.method.as_bytes(),
          r.target.as_bytes(),
          r.headers
            .iter()
            .map(|f| (f.name.as_bytes(), f.value.as_bytes())),
        ),
        other => Err(format!("thhp req failed: {other:?}")),
      }
    },
    move |head| {
      fields.clear();
      let (parsed, end) = match thhp::Request::parse(head, &mut fields) {
        Ok(thhp::Complete(v)) => v,
        other => panic!("thhp req parse failed: {other:?}"),
      };
      let mut acc = end as u64 + parsed.method.len() as u64 + parsed.target.len() as u64;
      for f in parsed.headers {
        acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
      }
      acc
    },
  ));

  let mut fields = [httparse::EMPTY_HEADER; SLOTS];
  out.push(varied::case(
    shape,
    other("httparse", "httparse SIMD (parse + walk)", notes::HTTPARSE),
    |head| {
      let mut fields = [httparse::EMPTY_HEADER; SLOTS];
      let mut parsed = httparse::Request::new(&mut fields);
      match parsed.parse(head) {
        Ok(httparse::Status::Complete(end)) => verify_request(
          head,
          end,
          parsed.method.unwrap_or_default().as_bytes(),
          parsed.path.unwrap_or_default().as_bytes(),
          parsed.headers.iter().map(|f| (f.name.as_bytes(), f.value)),
        ),
        other => Err(format!("httparse req failed: {other:?}")),
      }
    },
    move |head| {
      let mut parsed = httparse::Request::new(&mut fields);
      match parsed.parse(head) {
        Ok(httparse::Status::Complete(end)) => {
          let mut acc = end as u64
            + parsed.method.map_or(0, str::len) as u64
            + parsed.path.map_or(0, str::len) as u64;
          for f in parsed.headers.iter() {
            acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
          }
          acc
        }
        other => panic!("httparse req failed: {other:?}"),
      }
    },
  ));

  let limits = simoom_http1::Limits::default();
  let mut fields = [simoom_http1::EMPTY_HEADER; SLOTS];
  out.push(varied::case(
    shape,
    other(
      "simoom-http1",
      "simoom-http1 parse_request + walk",
      notes::SIMOOM_REQUEST,
    ),
    move |head| {
      let mut fields = [simoom_http1::EMPTY_HEADER; SLOTS];
      match simoom_http1::parse_request(head, &mut fields, &limits) {
        Ok(simoom_http1::Status::Complete(r)) => verify_request(
          head,
          r.head_len,
          r.method,
          r.target,
          r.headers.iter().map(|f| (f.name, f.value)),
        ),
        other => Err(format!("simoom req failed: {other:?}")),
      }
    },
    move |head| {
      let parsed = match simoom_http1::parse_request(head, &mut fields, &limits) {
        Ok(simoom_http1::Status::Complete(r)) => r,
        other => panic!("simoom req failed: {other:?}"),
      };
      let mut acc =
        parsed.head_len as u64 + parsed.method.len() as u64 + parsed.target.len() as u64;
      for f in parsed.headers {
        acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
      }
      acc
    },
  ));

  let mut fields = [phr_header::default(); SLOTS];
  out.push(varied::case(
    shape,
    other(
      "picohttpparser-sys",
      "picohttpparser-sys (C-FFI)",
      notes::PICO,
    ),
    |head| {
      let mut fields = [phr_header::default(); SLOTS];
      let parsed = pico_request(head, &mut fields).ok_or("pico refused the head")?;
      verify_request(
        head,
        parsed.end,
        pico_part(head, parsed.method, parsed.method_len)?,
        pico_part(head, parsed.path, parsed.path_len)?,
        pico_fields(head, &fields[..parsed.fields])?.into_iter(),
      )
    },
    move |head| {
      let parsed = pico_request(head, &mut fields).expect("pico req");
      let mut acc = parsed.end as u64 + parsed.method_len as u64 + parsed.path_len as u64;
      for f in &fields[..parsed.fields] {
        acc = acc.wrapping_add(f.name_len as u64 + f.value_len as u64);
      }
      acc
    },
  ));
}

fn response_cases(shape: &Shape, out: &mut Vec<BenchCase>) {
  out.push(varied::floor(shape));

  let mut slots = HeaderSlots::<SLOTS>::new();
  out.push(varied::case(
    shape,
    fulmar(
      "h1-proto HeaderSlots Strict (memspan)",
      "memspan_strict",
      notes::FULMAR_RESPONSE,
    ),
    |head| {
      let mut slots = HeaderSlots::<SLOTS>::new();
      let parsed = parse_response_head_into(head, &mut slots, ParseOptions::strict())
        .map_err(|e| format!("err: {e:?}"))?
        .ok_or("incomplete")?;
      let line = parsed.status_line();
      verify_response(
        head,
        parsed.consumed(),
        line.code,
        line.reason,
        parsed.headers().map(|f| (f.name_bytes(), f.value())),
      )
    },
    move |head| {
      let parsed = parse_response_head_into(head, &mut slots, ParseOptions::strict())
        .expect("slots resp strict")
        .expect("complete");
      let mut acc = parsed.consumed() as u64
        + u64::from(parsed.status_line().code)
        + parsed.status_line().reason.len() as u64;
      for f in parsed.headers() {
        acc = acc.wrapping_add(f.name_bytes().len() as u64 + f.value().len() as u64);
      }
      acc
    },
  ));

  let mut scratch = [0u8; 256];
  out.push(varied::case(
    shape,
    fulmar(
      "h1-proto Connection::handle + walk (memspan)",
      "memspan_conn_walk",
      notes::FULMAR_CONNECTION_RESPONSE,
    ),
    |head| {
      let mut connection = Connection::<Client, General>::new();
      let mut scratch = [0u8; 256];
      write_minimal_client_req(&mut connection, &mut scratch);
      let mut items = connection.handle(head);
      match items.next() {
        Ok(Some(Item::Head {
          view,
          line: StartLine::Status(line),
          ..
        })) => verify_response(
          head,
          items.consumed(),
          line.code,
          line.reason,
          view.headers().map(|(k, v)| (k.as_bytes(), v)),
        ),
        other => Err(format!("unexpected item: {other:?}")),
      }
    },
    move |head| {
      let mut connection = Connection::<Client, General>::new();
      write_minimal_client_req(&mut connection, &mut scratch);
      let mut items = connection.handle(head);
      match items.next() {
        Ok(Some(Item::Head {
          view,
          line: StartLine::Status(line),
          ..
        })) => {
          let mut acc = u64::from(line.code) + line.reason.len() as u64;
          for (k, v) in view.headers() {
            acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
          }
          acc
        }
        other => panic!("conn resp walk failed: {other:?}"),
      }
    },
  ));

  let mut slots = HeaderSlots::<SLOTS>::new();
  let mut scratch = [0u8; 256];
  out.push(varied::case(
    shape,
    fulmar(
      "h1-proto Connection::handle_into + walk (memspan)",
      "memspan_conn_walk_into",
      notes::FULMAR_CONNECTION_RESPONSE,
    ),
    |head| {
      let mut slots = HeaderSlots::<SLOTS>::new();
      let mut connection = Connection::<Client, General>::new();
      let mut scratch = [0u8; 256];
      write_minimal_client_req(&mut connection, &mut scratch);
      let mut items = connection.handle_into(head, &mut slots);
      match items.next() {
        Ok(Some(Item::Head {
          view,
          line: StartLine::Status(line),
          ..
        })) => verify_response(
          head,
          items.consumed(),
          line.code,
          line.reason,
          view.headers().map(|(k, v)| (k.as_bytes(), v)),
        ),
        other => Err(format!("unexpected item: {other:?}")),
      }
    },
    move |head| {
      let mut connection = Connection::<Client, General>::new();
      write_minimal_client_req(&mut connection, &mut scratch);
      let mut items = connection.handle_into(head, &mut slots);
      match items.next() {
        Ok(Some(Item::Head {
          view,
          line: StartLine::Status(line),
          ..
        })) => {
          let mut acc = u64::from(line.code) + line.reason.len() as u64;
          for (k, v) in view.headers() {
            acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
          }
          acc
        }
        other => panic!("conn resp walk failed: {other:?}"),
      }
    },
  ));

  let mut fields: Vec<verilith_http::Header> = Vec::with_capacity(SLOTS);
  out.push(varied::case(
    shape,
    other(
      "verilith-http",
      "verilith-http parse_response + walk",
      notes::VERILITH_RESPONSE,
    ),
    |head| {
      let mut fields = Vec::with_capacity(SLOTS);
      match verilith_http::parse_response(head, false, false, &mut fields) {
        Ok(verilith_http::Status::Complete(r)) => {
          verify_response(head, r.head_len, r.status(), r.reason(), r.headers(&fields))
        }
        other => Err(format!("verilith resp failed: {other:?}")),
      }
    },
    move |head| {
      let parsed = match verilith_http::parse_response(head, false, false, &mut fields) {
        Ok(verilith_http::Status::Complete(r)) => r,
        other => panic!("verilith resp failed: {other:?}"),
      };
      let mut acc = u64::from(parsed.status()) + parsed.reason().len() as u64;
      for (k, v) in parsed.headers(&fields) {
        acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
      }
      acc
    },
  ));

  let mut fields: Vec<thhp::HeaderField<'static>> = Vec::with_capacity(SLOTS);
  out.push(varied::case(
    shape,
    other("thhp", "thhp Response::parse + walk", notes::THHP),
    |head| {
      let mut fields: Vec<thhp::HeaderField<'_>> = Vec::with_capacity(SLOTS);
      match thhp::Response::parse(head, &mut fields) {
        Ok(thhp::Complete((r, end))) => verify_response(
          head,
          end,
          r.status,
          r.reason.as_bytes(),
          r.headers
            .iter()
            .map(|f| (f.name.as_bytes(), f.value.as_bytes())),
        ),
        other => Err(format!("thhp resp failed: {other:?}")),
      }
    },
    move |head| {
      fields.clear();
      let (parsed, end) = match thhp::Response::parse(head, &mut fields) {
        Ok(thhp::Complete(v)) => v,
        other => panic!("thhp resp failed: {other:?}"),
      };
      let mut acc = end as u64 + u64::from(parsed.status) + parsed.reason.len() as u64;
      for f in parsed.headers {
        acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
      }
      acc
    },
  ));

  let mut fields = [httparse::EMPTY_HEADER; SLOTS];
  out.push(varied::case(
    shape,
    other("httparse", "httparse SIMD (parse + walk)", notes::HTTPARSE),
    |head| {
      let mut fields = [httparse::EMPTY_HEADER; SLOTS];
      let mut parsed = httparse::Response::new(&mut fields);
      match parsed.parse(head) {
        Ok(httparse::Status::Complete(end)) => verify_response(
          head,
          end,
          parsed.code.unwrap_or_default(),
          parsed.reason.unwrap_or_default().as_bytes(),
          parsed.headers.iter().map(|f| (f.name.as_bytes(), f.value)),
        ),
        other => Err(format!("httparse resp failed: {other:?}")),
      }
    },
    move |head| {
      let mut parsed = httparse::Response::new(&mut fields);
      match parsed.parse(head) {
        Ok(httparse::Status::Complete(end)) => {
          let mut acc = end as u64
            + u64::from(parsed.code.unwrap_or(0))
            + parsed.reason.map_or(0, str::len) as u64;
          for f in parsed.headers.iter() {
            acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
          }
          acc
        }
        other => panic!("httparse resp failed: {other:?}"),
      }
    },
  ));

  let limits = simoom_http1::Limits::default();
  let mut fields = [simoom_http1::EMPTY_HEADER; SLOTS];
  out.push(varied::case(
    shape,
    other(
      "simoom-http1",
      "simoom-http1 parse_response + walk",
      notes::SIMOOM_RESPONSE,
    ),
    move |head| {
      let mut fields = [simoom_http1::EMPTY_HEADER; SLOTS];
      match simoom_http1::parse_response(head, &mut fields, &limits, b"GET") {
        Ok(simoom_http1::Status::Complete(r)) => verify_response(
          head,
          r.head_len,
          r.status,
          r.reason,
          r.headers.iter().map(|f| (f.name, f.value)),
        ),
        other => Err(format!("simoom resp failed: {other:?}")),
      }
    },
    move |head| {
      let parsed = match simoom_http1::parse_response(head, &mut fields, &limits, b"GET") {
        Ok(simoom_http1::Status::Complete(r)) => r,
        other => panic!("simoom resp failed: {other:?}"),
      };
      let mut acc = parsed.head_len as u64 + u64::from(parsed.status) + parsed.reason.len() as u64;
      for f in parsed.headers {
        acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
      }
      acc
    },
  ));

  let mut fields = [phr_header::default(); SLOTS];
  out.push(varied::case(
    shape,
    other(
      "picohttpparser-sys",
      "picohttpparser-sys (C-FFI)",
      notes::PICO,
    ),
    |head| {
      let mut fields = [phr_header::default(); SLOTS];
      let parsed = pico_response(head, &mut fields).ok_or("pico refused the head")?;
      verify_response(
        head,
        parsed.end,
        parsed.status as u16,
        pico_part(head, parsed.reason, parsed.reason_len)?,
        pico_fields(head, &fields[..parsed.fields])?.into_iter(),
      )
    },
    move |head| {
      let parsed = pico_response(head, &mut fields).expect("pico resp");
      let mut acc = parsed.end as u64 + parsed.status as u64 + parsed.reason_len as u64;
      for f in &fields[..parsed.fields] {
        acc = acc.wrapping_add(f.name_len as u64 + f.value_len as u64);
      }
      acc
    },
  ));
}

struct PicoRequest {
  end: usize,
  method: *const c_char,
  method_len: usize,
  path: *const c_char,
  path_len: usize,
  fields: usize,
}

#[inline(always)]
fn pico_request(head: &[u8], fields: &mut [phr_header; SLOTS]) -> Option<PicoRequest> {
  let mut method = ptr::null();
  let mut method_len = 0;
  let mut path = ptr::null();
  let mut path_len = 0;
  let mut minor = 0;
  let mut count = fields.len();
  // SAFETY: `head` is valid for `head.len()` bytes, `fields` has `count` initialized slots, and the
  // other out-pointers are live locals.
  let end = unsafe {
    picohttpparser_sys::phr_parse_request(
      head.as_ptr().cast(),
      head.len(),
      &mut method,
      &mut method_len,
      &mut path,
      &mut path_len,
      &mut minor,
      fields.as_mut_ptr(),
      &mut count,
      0,
    )
  };
  (end > 0).then_some(PicoRequest {
    end: end as usize,
    method,
    method_len,
    path,
    path_len,
    fields: count,
  })
}

struct PicoResponse {
  end: usize,
  status: i32,
  reason: *const c_char,
  reason_len: usize,
  fields: usize,
}

#[inline(always)]
fn pico_response(head: &[u8], fields: &mut [phr_header; SLOTS]) -> Option<PicoResponse> {
  let mut minor = 0;
  let mut status = 0;
  let mut reason = ptr::null();
  let mut reason_len = 0;
  let mut count = fields.len();
  // SAFETY: as in `pico_request`.
  let end = unsafe {
    picohttpparser_sys::phr_parse_response(
      head.as_ptr().cast(),
      head.len(),
      &mut minor,
      &mut status,
      &mut reason,
      &mut reason_len,
      fields.as_mut_ptr(),
      &mut count,
      0,
    )
  };
  (end > 0).then_some(PicoResponse {
    end: end as usize,
    status,
    reason,
    reason_len,
    fields: count,
  })
}

/// The part of `head` that a pointer from picohttpparser names, found by its distance from the
/// start, so that nothing is read through a pointer from C.
fn pico_part(head: &[u8], part: *const c_char, len: usize) -> Result<&[u8], String> {
  let start = (part as usize).wrapping_sub(head.as_ptr() as usize);
  head
    .get(start..start.saturating_add(len))
    .ok_or_else(|| String::from("pico names bytes outside the head"))
}

type Pair<'a> = (&'a [u8], &'a [u8]);

fn pico_fields<'a>(head: &'a [u8], fields: &[phr_header]) -> Result<Vec<Pair<'a>>, String> {
  fields
    .iter()
    .map(|f| {
      Ok((
        pico_part(head, f.name, f.name_len)?,
        pico_part(head, f.value, f.value_len)?,
      ))
    })
    .collect()
}
