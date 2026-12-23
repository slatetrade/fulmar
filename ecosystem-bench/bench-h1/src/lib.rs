//! Suites 1, 2, and 3: HTTP/1.1 head parsing, chunked decoding, and outbound
//! head encoding comparing `h1-proto` (`memspan`) against Rust and C competitors.

mod varied;

use std::collections::BTreeMap;
use std::hint::black_box;
use std::io::{self, Read};
use std::pin::Pin;
use std::ptr;
use std::sync::Arc;
use std::task::{Context, Poll};

use bench_common::fixtures::{
  CLASSIC_HTTPARSE, ChunkedFixture, FNV_OFFSET, GET_BROWSER_SRC, MINIMAL_API_GET, MINIMAL_REQUEST,
  REQUEST_FIELDS_SRC, RESPONSE_SRC, RequestOracle, ResponseOracle, fnv1a_bytes,
  hash_header_ordered, hash_header_pair, normalize_crlf_head,
};
use bench_common::{BenchCase, CaseMeta, notes};
use bytecodec::bytes::RemainingBytesDecoder;
use bytecodec::{DecodeExt, EncodeExt};
use bytes::{BufMut, BytesMut};
use futures_lite::future::block_on;
use futures_lite::io::{AsyncRead, AsyncWrite};
use h1_proto::{
  BodyPlan, Client, Connection, General, HeaderSlots, Item, ParseOptions, ParsedChunk, Server,
  StartLine, Target, Version, parse_chunk, parse_chunk_size, parse_chunk_trailers_into,
  parse_request_head_into, parse_response_head_into,
};
use trillium_http::{HttpConfig, HttpContext, parse_head_for_bench};

/// The most one chunk may announce, for `parse_chunk`: a bound a server would set.
const MAX_CHUNK: usize = 1 << 20;

pub fn crate_versions() -> BTreeMap<&'static str, &'static str> {
  let mut m = BTreeMap::new();
  m.insert("h1-proto", "workspace (std+memspan)");
  m.insert("verilith-http", "0.1.0");
  m.insert("thhp", "0.2.0");
  m.insert("httparse", "1.10.1 (std+simd)");
  m.insert("simoom-http1", "0.2.0");
  m.insert("picohttpparser-sys", "1.0.0 (sse4 on x86-64)");
  m.insert("httpcodec", "0.2.3");
  m.insert("trillium-http", "1.8.4");
  m.insert("chunked_transfer", "1.5.0");
  m.insert("http", "1.6.0");
  m
}

struct SliceTransport {
  data: &'static [u8],
  pos: usize,
}

impl SliceTransport {
  fn new(data: &'static [u8]) -> Self {
    Self { data, pos: 0 }
  }
}

impl AsyncRead for SliceTransport {
  fn poll_read(
    mut self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    let rem = &self.data[self.pos..];
    let n = rem.len().min(buf.len());
    buf[..n].copy_from_slice(&rem[..n]);
    self.pos += n;
    Poll::Ready(Ok(n))
  }
}

impl AsyncWrite for SliceTransport {
  fn poll_write(
    self: Pin<&mut Self>,
    _cx: &mut Context<'_>,
    buf: &[u8],
  ) -> Poll<io::Result<usize>> {
    Poll::Ready(Ok(buf.len()))
  }

  fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }

  fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

fn target_bytes(t: Target<'_>) -> &[u8] {
  match t {
    Target::Origin { path_and_query } => path_and_query.as_bytes(),
    Target::Absolute { uri } => uri.as_bytes(),
    Target::Authority { host_port } => host_port.as_bytes(),
    Target::Asterisk => b"*",
  }
}

fn version_minor(v: Version) -> u8 {
  match v {
    Version::Http11 => 1,
    Version::Http10 => 0,
  }
}

fn write_minimal_client_req(conn: &mut Connection<Client, General>, scratch: &mut [u8]) {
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
    .expect("write minimal client request");
}

fn verify_ordered_headers<'a>(
  oracle_count: usize,
  oracle_hash: u64,
  iter: impl Iterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<(), String> {
  let mut count = 0usize;
  let mut h = FNV_OFFSET;
  for (name, value) in iter {
    count += 1;
    h = hash_header_ordered(h, name, value);
  }
  if count != oracle_count {
    return Err(format!("header count {count} != {oracle_count}"));
  }
  if h != oracle_hash {
    return Err(format!("header hash {h:#x} != {oracle_hash:#x}"));
  }
  Ok(())
}

fn req_cases(
  workload_id: &'static str,
  workload_label: &'static str,
  oracle: RequestOracle,
) -> Vec<BenchCase> {
  let wire_static: &'static [u8] = Box::leak(oracle.wire.clone().into_boxed_slice());
  let input_bytes = wire_static.len();
  let mut out = Vec::new();

  // h1-proto HeaderSlots Strict (memspan)
  {
    let o_check = oracle.clone();
    let mut slots: HeaderSlots<64> = HeaderSlots::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto HeaderSlots Strict (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_strict",
        is_reference_floor: false,
        scope_note: notes::FULMAR_REQUEST,
      },
      check: Box::new(move || {
        let mut s: HeaderSlots<64> = HeaderSlots::new();
        let head = parse_request_head_into(&o_check.wire, &mut s, ParseOptions::strict())
          .map_err(|e| format!("err: {e:?}"))?
          .ok_or_else(|| String::from("incomplete"))?;
        if head.consumed() != o_check.wire.len()
          || head.request_line().method != o_check.method.as_str()
          || target_bytes(head.request_line().target) != o_check.target.as_bytes()
          || version_minor(head.request_line().version) != o_check.minor_version
        {
          return Err(String::from("request line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          head.headers().map(|f| (f.name_bytes(), f.value())),
        )
      }),
      run: Box::new(move || {
        let head =
          parse_request_head_into(black_box(wire_static), &mut slots, ParseOptions::strict())
            .expect("slots strict")
            .expect("complete");
        let rl = head.request_line();
        let mut acc =
          head.consumed() as u64 + rl.method.len() as u64 + target_bytes(rl.target).len() as u64;
        for f in head.headers() {
          acc = acc.wrapping_add(f.name_bytes().len() as u64 + f.value().len() as u64);
        }
        acc
      }),
    });
  }

  // The same for a caller that takes the method and the target as bytes
  {
    let o_check = oracle.clone();
    let mut slots: HeaderSlots<64> = HeaderSlots::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto HeaderSlots Strict, bytes (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_strict_bytes",
        is_reference_floor: false,
        scope_note: notes::FULMAR_REQUEST,
      },
      check: Box::new(move || {
        let mut s: HeaderSlots<64> = HeaderSlots::new();
        let head = parse_request_head_into(&o_check.wire, &mut s, ParseOptions::strict())
          .map_err(|e| format!("err: {e:?}"))?
          .ok_or_else(|| String::from("incomplete"))?;
        if head.consumed() != o_check.wire.len()
          || head.method_bytes() != o_check.method.as_bytes()
          || head.target_bytes() != o_check.target.as_bytes()
          || version_minor(head.version()) != o_check.minor_version
        {
          return Err(String::from("request line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          head.headers().map(|f| (f.name_bytes(), f.value())),
        )
      }),
      run: Box::new(move || {
        let head =
          parse_request_head_into(black_box(wire_static), &mut slots, ParseOptions::strict())
            .expect("slots strict")
            .expect("complete");
        let mut acc = head.consumed() as u64
          + head.method_bytes().len() as u64
          + head.target_bytes().len() as u64;
        for f in head.headers() {
          acc = acc.wrapping_add(f.name_bytes().len() as u64 + f.value().len() as u64);
        }
        acc
      }),
    });
  }

  // h1-proto Connection::handle head-only (memspan)
  {
    let o_check = oracle.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_only",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle head-only (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_conn_head",
        is_reference_floor: false,
        scope_note: notes::FULMAR_CONNECTION_REQUEST,
      },
      check: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        let mut items = conn.handle(&o_check.wire);
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Request(rl),
            ..
          })) => {
            if rl.method != o_check.method.as_str()
              || target_bytes(rl.target) != o_check.target.as_bytes()
            {
              return Err(String::from("conn request line mismatch"));
            }
            verify_ordered_headers(
              o_check.headers.len(),
              o_check.ordered_hash,
              view.headers().map(|(k, v)| (k.as_bytes(), v)),
            )
          }
          other => Err(format!("unexpected item: {other:?}")),
        }
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        let mut items = conn.handle(black_box(wire_static));
        match items.next() {
          Ok(Some(Item::Head {
            line: StartLine::Request(rl),
            ..
          })) => rl.method.len() as u64 + target_bytes(rl.target).len() as u64,
          other => panic!("conn head-only failed: {other:?}"),
        }
      }),
    });
  }

  // h1-proto Connection::handle + walk (memspan)
  {
    let o_check = oracle.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle + walk (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_conn_walk",
        is_reference_floor: false,
        scope_note: notes::FULMAR_CONNECTION_REQUEST,
      },
      check: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        let mut items = conn.handle(&o_check.wire);
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Request(rl),
            ..
          })) => {
            if rl.method != o_check.method.as_str()
              || target_bytes(rl.target) != o_check.target.as_bytes()
            {
              return Err(String::from("request line mismatch"));
            }
            verify_ordered_headers(
              o_check.headers.len(),
              o_check.ordered_hash,
              view.headers().map(|(k, v)| (k.as_bytes(), v)),
            )
          }
          other => Err(format!("unexpected item: {other:?}")),
        }
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        let mut items = conn.handle(black_box(wire_static));
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Request(rl),
            ..
          })) => {
            let mut acc = rl.method.len() as u64 + target_bytes(rl.target).len() as u64;
            for (k, v) in view.headers() {
              acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
            }
            acc
          }
          other => panic!("conn walk failed: {other:?}"),
        }
      }),
    });
  }

  // h1-proto Connection::handle_into + walk (memspan)
  {
    let o_check = oracle.clone();
    let mut slots = HeaderSlots::<64>::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle_into + walk (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_conn_walk_into",
        is_reference_floor: false,
        scope_note: notes::FULMAR_CONNECTION_REQUEST,
      },
      check: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        let mut slots = HeaderSlots::<64>::new();
        let mut items = conn.handle_into(&o_check.wire, &mut slots);
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Request(rl),
            ..
          })) => {
            if rl.method != o_check.method.as_str()
              || target_bytes(rl.target) != o_check.target.as_bytes()
            {
              return Err(String::from("request line mismatch"));
            }
            verify_ordered_headers(
              o_check.headers.len(),
              o_check.ordered_hash,
              view.headers().map(|(k, v)| (k.as_bytes(), v)),
            )
          }
          other => Err(format!("unexpected item: {other:?}")),
        }
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        let mut items = conn.handle_into(black_box(wire_static), &mut slots);
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Request(rl),
            ..
          })) => {
            let mut acc = rl.method.len() as u64 + target_bytes(rl.target).len() as u64;
            for (k, v) in view.headers() {
              acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
            }
            acc
          }
          other => panic!("conn walk failed: {other:?}"),
        }
      }),
    });
  }

  // verilith-http parse_request + walk
  {
    let o_check = oracle.clone();
    let mut hdrs: Vec<verilith_http::Header> = Vec::with_capacity(64);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "verilith-http",
        input_bytes,
        implementation: "verilith-http parse_request + walk",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::VERILITH_REQUEST,
      },
      check: Box::new(move || {
        let mut h = Vec::with_capacity(64);
        let req = match verilith_http::parse_request(&o_check.wire, &mut h) {
          Ok(verilith_http::Status::Complete(r)) => r,
          other => return Err(format!("verilith req failed: {other:?}")),
        };
        if req.head_len != o_check.wire.len()
          || req.method() != o_check.method.as_bytes()
          || req.target() != o_check.target.as_bytes()
          || req.minor_version() != o_check.minor_version
        {
          return Err(String::from("verilith request line mismatch"));
        }
        verify_ordered_headers(o_check.headers.len(), o_check.ordered_hash, req.headers(&h))
      }),
      run: Box::new(move || {
        let req = match verilith_http::parse_request(black_box(wire_static), &mut hdrs) {
          Ok(verilith_http::Status::Complete(r)) => r,
          other => panic!("verilith req parse failed: {other:?}"),
        };
        let mut acc = req.head_len as u64 + req.method().len() as u64 + req.target().len() as u64;
        for (k, v) in req.headers(&hdrs) {
          acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
        }
        acc
      }),
    });
  }

  // thhp Request::parse + walk
  {
    let o_check = oracle.clone();
    let mut hdrs: Vec<thhp::HeaderField<'static>> = Vec::with_capacity(64);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "thhp",
        input_bytes,
        implementation: "thhp Request::parse + walk",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::THHP,
      },
      check: Box::new(move || {
        let mut h: Vec<thhp::HeaderField<'_>> = Vec::with_capacity(64);
        let (req, len) = match thhp::Request::parse(&o_check.wire, &mut h) {
          Ok(thhp::Complete(v)) => v,
          other => return Err(format!("thhp req failed: {other:?}")),
        };
        if len != o_check.wire.len()
          || req.method != o_check.method.as_str()
          || req.target != o_check.target.as_str()
          || req.minor_version != o_check.minor_version
        {
          return Err(String::from("thhp request line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          req
            .headers
            .iter()
            .map(|f| (f.name.as_bytes(), f.value.as_bytes())),
        )
      }),
      run: Box::new(move || {
        hdrs.clear();
        let (req, len) = match thhp::Request::parse(black_box(wire_static), &mut hdrs) {
          Ok(thhp::Complete(v)) => v,
          other => panic!("thhp req parse failed: {other:?}"),
        };
        let mut acc = len as u64 + req.method.len() as u64 + req.target.len() as u64;
        for f in req.headers {
          acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
        }
        acc
      }),
    });
  }

  // httparse SIMD (parse only)
  {
    let o_check = oracle.clone();
    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_only",
        contender_id: "httparse",
        input_bytes,
        implementation: "httparse SIMD (parse only)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::HTTPARSE,
      },
      check: Box::new(move || {
        let mut h = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut h);
        let n = match req.parse(&o_check.wire) {
          Ok(httparse::Status::Complete(n)) => n,
          other => return Err(format!("httparse req failed: {other:?}")),
        };
        if n != o_check.wire.len()
          || req.method != Some(o_check.method.as_str())
          || req.path != Some(o_check.target.as_str())
          || req.version != Some(o_check.minor_version)
        {
          return Err(String::from("httparse request line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          req.headers.iter().map(|f| (f.name.as_bytes(), f.value)),
        )
      }),
      run: Box::new(move || {
        let mut req = httparse::Request::new(&mut hdrs);
        match req.parse(black_box(wire_static)) {
          Ok(httparse::Status::Complete(n)) => n as u64 ^ req.headers.len() as u64,
          other => panic!("httparse req failed: {other:?}"),
        }
      }),
    });
  }

  // httparse SIMD (parse + walk)
  {
    let o_check = oracle.clone();
    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "httparse",
        input_bytes,
        implementation: "httparse SIMD (parse + walk)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::HTTPARSE,
      },
      check: Box::new(move || {
        let mut h = [httparse::EMPTY_HEADER; 64];
        let mut req = httparse::Request::new(&mut h);
        let n = match req.parse(&o_check.wire) {
          Ok(httparse::Status::Complete(n)) => n,
          other => return Err(format!("httparse req failed: {other:?}")),
        };
        if n != o_check.wire.len() {
          return Err(String::from("consumed mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          req.headers.iter().map(|f| (f.name.as_bytes(), f.value)),
        )
      }),
      run: Box::new(move || {
        let mut req = httparse::Request::new(&mut hdrs);
        match req.parse(black_box(wire_static)) {
          Ok(httparse::Status::Complete(n)) => {
            let mut acc = n as u64
              + req.method.map_or(0, str::len) as u64
              + req.path.map_or(0, str::len) as u64;
            for f in req.headers.iter() {
              acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
            }
            acc
          }
          other => panic!("httparse req failed: {other:?}"),
        }
      }),
    });
  }

  // simoom-http1 parse_request + walk
  {
    let o_check = oracle.clone();
    let lim = simoom_http1::Limits::default();
    let mut hdrs = [simoom_http1::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "simoom-http1",
        input_bytes,
        implementation: "simoom-http1 parse_request + walk",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::SIMOOM_REQUEST,
      },
      check: Box::new(move || {
        let mut h = [simoom_http1::EMPTY_HEADER; 64];
        let req = match simoom_http1::parse_request(&o_check.wire, &mut h, &lim) {
          Ok(simoom_http1::Status::Complete(r)) => r,
          other => return Err(format!("simoom req failed: {other:?}")),
        };
        if req.head_len != o_check.wire.len()
          || req.method != o_check.method.as_bytes()
          || req.target != o_check.target.as_bytes()
        {
          return Err(String::from("simoom request line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          req.headers.iter().map(|f| (f.name, f.value)),
        )
      }),
      run: Box::new(move || {
        let req = match simoom_http1::parse_request(black_box(wire_static), &mut hdrs, &lim) {
          Ok(simoom_http1::Status::Complete(r)) => r,
          other => panic!("simoom req failed: {other:?}"),
        };
        let mut acc = req.head_len as u64 + req.method.len() as u64 + req.target.len() as u64;
        for f in req.headers {
          acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
        }
        acc
      }),
    });
  }

  // picohttpparser-sys (C-FFI)
  {
    let o_check = oracle.clone();
    let mut hdrs = [picohttpparser_sys::phr_header::default(); 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "picohttpparser-sys",
        input_bytes,
        implementation: "picohttpparser-sys (C-FFI)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::PICO,
      },
      check: Box::new(move || {
        let mut h = [picohttpparser_sys::phr_header::default(); 64];
        let mut method: *const libc::c_char = ptr::null();
        let mut method_len: libc::size_t = 0;
        let mut path: *const libc::c_char = ptr::null();
        let mut path_len: libc::size_t = 0;
        let mut minor: libc::c_int = 0;
        let mut num_headers: libc::size_t = h.len();
        // SAFETY: `o_check.wire` is a valid byte slice and all out-pointers are valid
        // stack locals; `h` has `num_headers` initialized slots.
        let rc = unsafe {
          picohttpparser_sys::phr_parse_request(
            o_check.wire.as_ptr().cast::<libc::c_char>(),
            o_check.wire.len(),
            &mut method,
            &mut method_len,
            &mut path,
            &mut path_len,
            &mut minor,
            h.as_mut_ptr(),
            &mut num_headers,
            0,
          )
        };
        if rc as usize != o_check.wire.len() {
          return Err(format!("pico req rc={rc} != {}", o_check.wire.len()));
        }
        if method.is_null() || path.is_null() {
          return Err(String::from("pico returned null request-line pointer"));
        }
        for hdr in &h[..num_headers] {
          if hdr.name.is_null() || hdr.value.is_null() {
            return Err(String::from("pico returned null header slice"));
          }
        }
        // SAFETY: On positive return and non-null verification above, picohttpparser
        // guarantees `method`, `path`, and `h[..num_headers]` point within `o_check.wire`.
        let (m_slice, p_slice) = unsafe {
          (
            std::slice::from_raw_parts(method.cast::<u8>(), method_len),
            std::slice::from_raw_parts(path.cast::<u8>(), path_len),
          )
        };
        if m_slice != o_check.method.as_bytes()
          || p_slice != o_check.target.as_bytes()
          || minor != libc::c_int::from(o_check.minor_version)
        {
          return Err(String::from("pico request line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          h[..num_headers].iter().map(|hdr| {
            // SAFETY: Non-null pointers verified above within `o_check.wire`.
            unsafe {
              (
                std::slice::from_raw_parts(hdr.name.cast::<u8>(), hdr.name_len),
                std::slice::from_raw_parts(hdr.value.cast::<u8>(), hdr.value_len),
              )
            }
          }),
        )
      }),
      run: Box::new(move || {
        let buf = black_box(wire_static);
        let mut method: *const libc::c_char = ptr::null();
        let mut method_len: libc::size_t = 0;
        let mut path: *const libc::c_char = ptr::null();
        let mut path_len: libc::size_t = 0;
        let mut minor: libc::c_int = 0;
        let mut num_headers: libc::size_t = hdrs.len();
        // SAFETY: `buf` is valid for `buf.len()` bytes; out-pointers and `hdrs` are valid.
        let rc = unsafe {
          picohttpparser_sys::phr_parse_request(
            buf.as_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut method,
            &mut method_len,
            &mut path,
            &mut path_len,
            &mut minor,
            hdrs.as_mut_ptr(),
            &mut num_headers,
            0,
          )
        };
        assert!(rc > 0, "pico req parse failed: {rc}");
        let mut acc = rc as u64 + method_len as u64 + path_len as u64;
        for hdr in &hdrs[..num_headers] {
          acc = acc.wrapping_add(hdr.name_len as u64 + hdr.value_len as u64);
        }
        acc
      }),
    });
  }

  // httpcodec RequestDecoder<NoBody>
  {
    let o_check = oracle.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_owned",
        contender_id: "httpcodec",
        input_bytes,
        implementation: "httpcodec RequestDecoder<NoBody>",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::HTTPCODEC,
      },
      check: Box::new(move || {
        let mut dec = httpcodec::RequestDecoder::<httpcodec::NoBodyDecoder>::default();
        let req = dec
          .decode_from_bytes(&o_check.wire)
          .map_err(|e| format!("httpcodec req failed: {e}"))?;
        if req.method().as_str() != o_check.method.as_str()
          || req.request_target().as_str() != o_check.target.as_str()
        {
          return Err(String::from("httpcodec request line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          req
            .header()
            .fields()
            .map(|f| (f.name().as_bytes(), f.value().as_bytes())),
        )
      }),
      run: Box::new(move || {
        let mut dec = httpcodec::RequestDecoder::<httpcodec::NoBodyDecoder>::default();
        let req = dec
          .decode_from_bytes(black_box(wire_static))
          .expect("httpcodec req");
        let mut acc =
          req.method().as_str().len() as u64 + req.request_target().as_str().len() as u64;
        for f in req.header().fields() {
          acc = acc.wrapping_add(f.name().len() as u64 + f.value().len() as u64);
        }
        acc
      }),
    });
  }

  // trillium-http parse_head_for_bench
  {
    let o_check = oracle;
    let ctx = Arc::new(HttpContext::new().with_config(
      HttpConfig::DEFAULT.with_request_buffer_initial_len(input_bytes.next_power_of_two().max(512)),
    ));
    let ctx_check = ctx.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_transport",
        contender_id: "trillium-http",
        input_bytes,
        implementation: "trillium-http parse_head_for_bench",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::TRILLIUM,
      },
      check: Box::new(move || {
        let conn = block_on(parse_head_for_bench(
          ctx_check.clone(),
          SliceTransport::new(wire_static),
        ))
        .map_err(|e| format!("trillium failed: {e}"))?;
        if conn.method().as_ref() != o_check.method.as_str()
          || conn.path_and_query() != o_check.target.as_str()
        {
          return Err(format!(
            "trillium start line mismatch: {} {}",
            conn.method(),
            conn.path_and_query()
          ));
        }
        let mut count = 0usize;
        let mut xor = 0u64;
        let mut sum = 0u64;
        for (name, values) in conn.request_headers().iter() {
          let nb = name.as_ref().as_bytes();
          for val in values.iter() {
            count += 1;
            let ph = hash_header_pair(nb, val.as_ref());
            xor ^= ph;
            sum = sum.wrapping_add(ph);
          }
        }
        if count != o_check.headers.len() || xor != o_check.bag_xor || sum != o_check.bag_sum {
          return Err(format!(
            "trillium headers mismatch count={count}/{} xor={xor:#x}/{:#x}",
            o_check.headers.len(),
            o_check.bag_xor
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let conn = block_on(parse_head_for_bench(
          ctx.clone(),
          SliceTransport::new(black_box(wire_static)),
        ))
        .expect("trillium parse");
        let mut acc = conn.method().as_ref().len() as u64 + conn.path_and_query().len() as u64;
        for (name, values) in conn.request_headers().iter() {
          let nlen = name.as_ref().len() as u64;
          for val in values.iter() {
            acc = acc.wrapping_add(nlen + val.as_ref().len() as u64);
          }
        }
        acc
      }),
    });
  }

  out
}

fn resp_cases(oracle: ResponseOracle) -> Vec<BenchCase> {
  let wire_static: &'static [u8] = Box::leak(oracle.wire.clone().into_boxed_slice());
  let input_bytes = wire_static.len();
  let mut out = Vec::new();

  // h1-proto HeaderSlots Strict (memspan)
  {
    let o_check = oracle.clone();
    let mut slots: HeaderSlots<64> = HeaderSlots::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto HeaderSlots Strict (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_strict",
        is_reference_floor: false,
        scope_note: notes::FULMAR_RESPONSE,
      },
      check: Box::new(move || {
        let mut s: HeaderSlots<64> = HeaderSlots::new();
        let head = parse_response_head_into(&o_check.wire, &mut s, ParseOptions::strict())
          .map_err(|e| format!("err: {e:?}"))?
          .ok_or_else(|| String::from("incomplete"))?;
        if head.consumed() != o_check.wire.len() || head.status_line().code != o_check.status {
          return Err(String::from("status line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          head.headers().map(|f| (f.name_bytes(), f.value())),
        )
      }),
      run: Box::new(move || {
        let head =
          parse_response_head_into(black_box(wire_static), &mut slots, ParseOptions::strict())
            .expect("slots resp strict")
            .expect("complete");
        let mut acc = head.consumed() as u64
          + u64::from(head.status_line().code)
          + head.status_line().reason.len() as u64;
        for f in head.headers() {
          acc = acc.wrapping_add(f.name_bytes().len() as u64 + f.value().len() as u64);
        }
        acc
      }),
    });
  }

  // h1-proto Connection::handle head-only (memspan)
  {
    let o_check = oracle.clone();
    let mut scratch = [0u8; 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_exchange_head_only",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle head-only (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_conn_head",
        is_reference_floor: false,
        scope_note: notes::FULMAR_CONNECTION_RESPONSE,
      },
      check: Box::new(move || {
        let mut conn = Connection::<Client, General>::new();
        let mut buf = [0u8; 256];
        write_minimal_client_req(&mut conn, &mut buf);
        let mut items = conn.handle(&o_check.wire);
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Status(sl),
            ..
          })) => {
            if sl.code != o_check.status || sl.reason != o_check.reason.as_bytes() {
              return Err(String::from("status mismatch"));
            }
            verify_ordered_headers(
              o_check.headers.len(),
              o_check.ordered_hash,
              view.headers().map(|(k, v)| (k.as_bytes(), v)),
            )
          }
          other => Err(format!("unexpected: {other:?}")),
        }
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Client, General>::new();
        write_minimal_client_req(&mut conn, &mut scratch);
        let mut items = conn.handle(black_box(wire_static));
        match items.next() {
          Ok(Some(Item::Head {
            line: StartLine::Status(sl),
            ..
          })) => u64::from(sl.code) + sl.reason.len() as u64,
          other => panic!("conn resp failed: {other:?}"),
        }
      }),
    });
  }

  // h1-proto Connection::handle + walk (memspan)
  {
    let o_check = oracle.clone();
    let mut scratch = [0u8; 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle + walk (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_conn_walk",
        is_reference_floor: false,
        scope_note: notes::FULMAR_CONNECTION_RESPONSE,
      },
      check: Box::new(move || {
        let mut conn = Connection::<Client, General>::new();
        let mut buf = [0u8; 256];
        write_minimal_client_req(&mut conn, &mut buf);
        let mut items = conn.handle(&o_check.wire);
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Status(sl),
            ..
          })) => {
            if sl.code != o_check.status {
              return Err(String::from("status mismatch"));
            }
            verify_ordered_headers(
              o_check.headers.len(),
              o_check.ordered_hash,
              view.headers().map(|(k, v)| (k.as_bytes(), v)),
            )
          }
          other => Err(format!("unexpected: {other:?}")),
        }
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Client, General>::new();
        write_minimal_client_req(&mut conn, &mut scratch);
        let mut items = conn.handle(black_box(wire_static));
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Status(sl),
            ..
          })) => {
            let mut acc = u64::from(sl.code) + sl.reason.len() as u64;
            for (k, v) in view.headers() {
              acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
            }
            acc
          }
          other => panic!("conn resp walk failed: {other:?}"),
        }
      }),
    });
  }

  // h1-proto Connection::handle_into + walk (memspan)
  {
    let o_check = oracle.clone();
    let mut slots = HeaderSlots::<64>::new();
    let mut scratch = [0u8; 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle_into + walk (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_conn_walk_into",
        is_reference_floor: false,
        scope_note: notes::FULMAR_CONNECTION_RESPONSE,
      },
      check: Box::new(move || {
        let mut conn = Connection::<Client, General>::new();
        let mut buf = [0u8; 256];
        write_minimal_client_req(&mut conn, &mut buf);
        let mut slots = HeaderSlots::<64>::new();
        let mut items = conn.handle_into(&o_check.wire, &mut slots);
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Status(sl),
            ..
          })) => {
            if sl.code != o_check.status {
              return Err(String::from("status mismatch"));
            }
            verify_ordered_headers(
              o_check.headers.len(),
              o_check.ordered_hash,
              view.headers().map(|(k, v)| (k.as_bytes(), v)),
            )
          }
          other => Err(format!("unexpected: {other:?}")),
        }
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Client, General>::new();
        write_minimal_client_req(&mut conn, &mut scratch);
        let mut items = conn.handle_into(black_box(wire_static), &mut slots);
        match items.next() {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Status(sl),
            ..
          })) => {
            let mut acc = u64::from(sl.code) + sl.reason.len() as u64;
            for (k, v) in view.headers() {
              acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
            }
            acc
          }
          other => panic!("conn resp walk failed: {other:?}"),
        }
      }),
    });
  }

  // verilith-http parse_response + walk
  {
    let o_check = oracle.clone();
    let mut hdrs: Vec<verilith_http::Header> = Vec::with_capacity(64);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "verilith-http",
        input_bytes,
        implementation: "verilith-http parse_response + walk",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::VERILITH_RESPONSE,
      },
      check: Box::new(move || {
        let mut h = Vec::with_capacity(64);
        let resp = match verilith_http::parse_response(&o_check.wire, false, false, &mut h) {
          Ok(verilith_http::Status::Complete(r)) => r,
          other => return Err(format!("verilith resp failed: {other:?}")),
        };
        if resp.head_len != o_check.wire.len()
          || resp.status() != o_check.status
          || resp.reason() != o_check.reason.as_bytes()
        {
          return Err(String::from("verilith status line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          resp.headers(&h),
        )
      }),
      run: Box::new(move || {
        let resp =
          match verilith_http::parse_response(black_box(wire_static), false, false, &mut hdrs) {
            Ok(verilith_http::Status::Complete(r)) => r,
            other => panic!("verilith resp failed: {other:?}"),
          };
        let mut acc = u64::from(resp.status()) + resp.reason().len() as u64;
        for (k, v) in resp.headers(&hdrs) {
          acc = acc.wrapping_add(k.len() as u64 + v.len() as u64);
        }
        acc
      }),
    });
  }

  // thhp Response::parse + walk
  {
    let o_check = oracle.clone();
    let mut hdrs: Vec<thhp::HeaderField<'static>> = Vec::with_capacity(64);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "thhp",
        input_bytes,
        implementation: "thhp Response::parse + walk",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::THHP,
      },
      check: Box::new(move || {
        let mut h: Vec<thhp::HeaderField<'_>> = Vec::with_capacity(64);
        let (resp, len) = match thhp::Response::parse(&o_check.wire, &mut h) {
          Ok(thhp::Complete(v)) => v,
          other => return Err(format!("thhp resp failed: {other:?}")),
        };
        if len != o_check.wire.len()
          || resp.status != o_check.status
          || resp.reason != o_check.reason.as_str()
        {
          return Err(String::from("thhp status line mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          resp
            .headers
            .iter()
            .map(|f| (f.name.as_bytes(), f.value.as_bytes())),
        )
      }),
      run: Box::new(move || {
        hdrs.clear();
        let (resp, len) = match thhp::Response::parse(black_box(wire_static), &mut hdrs) {
          Ok(thhp::Complete(v)) => v,
          other => panic!("thhp resp failed: {other:?}"),
        };
        let mut acc = len as u64 + u64::from(resp.status) + resp.reason.len() as u64;
        for f in resp.headers {
          acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
        }
        acc
      }),
    });
  }

  // httparse SIMD (parse only)
  {
    let o_check = oracle.clone();
    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_only",
        contender_id: "httparse",
        input_bytes,
        implementation: "httparse SIMD (parse only)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::HTTPARSE,
      },
      check: Box::new(move || {
        let mut h = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut h);
        let n = match resp.parse(&o_check.wire) {
          Ok(httparse::Status::Complete(n)) => n,
          other => return Err(format!("httparse resp failed: {other:?}")),
        };
        if n != o_check.wire.len()
          || resp.code != Some(o_check.status)
          || resp.reason != Some(o_check.reason.as_str())
        {
          return Err(String::from("httparse status mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          resp.headers.iter().map(|f| (f.name.as_bytes(), f.value)),
        )
      }),
      run: Box::new(move || {
        let mut resp = httparse::Response::new(&mut hdrs);
        match resp.parse(black_box(wire_static)) {
          Ok(httparse::Status::Complete(n)) => n as u64 ^ resp.headers.len() as u64,
          other => panic!("httparse resp failed: {other:?}"),
        }
      }),
    });
  }

  // httparse SIMD (parse + walk)
  {
    let o_check = oracle.clone();
    let mut hdrs = [httparse::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "httparse",
        input_bytes,
        implementation: "httparse SIMD (parse + walk)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::HTTPARSE,
      },
      check: Box::new(move || {
        let mut h = [httparse::EMPTY_HEADER; 64];
        let mut resp = httparse::Response::new(&mut h);
        let n = match resp.parse(&o_check.wire) {
          Ok(httparse::Status::Complete(n)) => n,
          other => return Err(format!("httparse resp failed: {other:?}")),
        };
        if n != o_check.wire.len() {
          return Err(String::from("consumed mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          resp.headers.iter().map(|f| (f.name.as_bytes(), f.value)),
        )
      }),
      run: Box::new(move || {
        let mut resp = httparse::Response::new(&mut hdrs);
        match resp.parse(black_box(wire_static)) {
          Ok(httparse::Status::Complete(n)) => {
            let mut acc =
              n as u64 + u64::from(resp.code.unwrap_or(0)) + resp.reason.map_or(0, str::len) as u64;
            for f in resp.headers.iter() {
              acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
            }
            acc
          }
          other => panic!("httparse resp failed: {other:?}"),
        }
      }),
    });
  }

  // simoom-http1 parse_response + walk
  {
    let o_check = oracle.clone();
    let lim = simoom_http1::Limits::default();
    let mut hdrs = [simoom_http1::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "simoom-http1",
        input_bytes,
        implementation: "simoom-http1 parse_response + walk",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::SIMOOM_RESPONSE,
      },
      check: Box::new(move || {
        let mut h = [simoom_http1::EMPTY_HEADER; 64];
        let resp = match simoom_http1::parse_response(&o_check.wire, &mut h, &lim, b"GET") {
          Ok(simoom_http1::Status::Complete(r)) => r,
          other => return Err(format!("simoom resp failed: {other:?}")),
        };
        if resp.head_len != o_check.wire.len()
          || resp.status != o_check.status
          || resp.reason != o_check.reason.as_bytes()
        {
          return Err(String::from("simoom status mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          resp.headers.iter().map(|f| (f.name, f.value)),
        )
      }),
      run: Box::new(move || {
        let resp =
          match simoom_http1::parse_response(black_box(wire_static), &mut hdrs, &lim, b"GET") {
            Ok(simoom_http1::Status::Complete(r)) => r,
            other => panic!("simoom resp failed: {other:?}"),
          };
        let mut acc = resp.head_len as u64 + u64::from(resp.status) + resp.reason.len() as u64;
        for f in resp.headers {
          acc = acc.wrapping_add(f.name.len() as u64 + f.value.len() as u64);
        }
        acc
      }),
    });
  }

  // picohttpparser-sys (C-FFI)
  {
    let o_check = oracle.clone();
    let mut hdrs = [picohttpparser_sys::phr_header::default(); 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "picohttpparser-sys",
        input_bytes,
        implementation: "picohttpparser-sys (C-FFI)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::PICO,
      },
      check: Box::new(move || {
        let mut h = [picohttpparser_sys::phr_header::default(); 64];
        let mut minor: libc::c_int = 0;
        let mut status: libc::c_int = 0;
        let mut msg: *const libc::c_char = ptr::null();
        let mut msg_len: libc::size_t = 0;
        let mut num_headers: libc::size_t = h.len();
        // SAFETY: Valid input slice and stack output buffers for picohttpparser.
        let rc = unsafe {
          picohttpparser_sys::phr_parse_response(
            o_check.wire.as_ptr().cast::<libc::c_char>(),
            o_check.wire.len(),
            &mut minor,
            &mut status,
            &mut msg,
            &mut msg_len,
            h.as_mut_ptr(),
            &mut num_headers,
            0,
          )
        };
        if rc as usize != o_check.wire.len() || status != libc::c_int::from(o_check.status) {
          return Err(format!("pico resp rc={rc} status={status}"));
        }
        if msg_len > 0 && msg.is_null() {
          return Err(String::from("pico returned null reason pointer"));
        }
        for hdr in &h[..num_headers] {
          if hdr.name.is_null() || hdr.value.is_null() {
            return Err(String::from("pico returned null header slice"));
          }
        }
        let reason_slice = if msg_len == 0 {
          &[][..]
        } else {
          // SAFETY: Non-null `msg` verified above within `o_check.wire`.
          unsafe { std::slice::from_raw_parts(msg.cast::<u8>(), msg_len) }
        };
        if reason_slice != o_check.reason.as_bytes() {
          return Err(String::from("pico reason mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          h[..num_headers].iter().map(|hdr| {
            // SAFETY: Non-null pointers verified above within `o_check.wire`.
            unsafe {
              (
                std::slice::from_raw_parts(hdr.name.cast::<u8>(), hdr.name_len),
                std::slice::from_raw_parts(hdr.value.cast::<u8>(), hdr.value_len),
              )
            }
          }),
        )
      }),
      run: Box::new(move || {
        let buf = black_box(wire_static);
        let mut minor: libc::c_int = 0;
        let mut status: libc::c_int = 0;
        let mut msg: *const libc::c_char = ptr::null();
        let mut msg_len: libc::size_t = 0;
        let mut num_headers: libc::size_t = hdrs.len();
        // SAFETY: Valid input slice and output buffers for picohttpparser.
        let rc = unsafe {
          picohttpparser_sys::phr_parse_response(
            buf.as_ptr().cast::<libc::c_char>(),
            buf.len(),
            &mut minor,
            &mut status,
            &mut msg,
            &mut msg_len,
            hdrs.as_mut_ptr(),
            &mut num_headers,
            0,
          )
        };
        assert!(rc > 0, "pico resp parse failed: {rc}");
        let mut acc = rc as u64 + status as u64 + msg_len as u64;
        for hdr in &hdrs[..num_headers] {
          acc = acc.wrapping_add(hdr.name_len as u64 + hdr.value_len as u64);
        }
        acc
      }),
    });
  }

  // httpcodec ResponseDecoder<NoBody>
  {
    let o_check = oracle;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_owned",
        contender_id: "httpcodec",
        input_bytes,
        implementation: "httpcodec ResponseDecoder<NoBody>",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: notes::HTTPCODEC,
      },
      check: Box::new(move || {
        let mut dec = httpcodec::ResponseDecoder::<httpcodec::NoBodyDecoder>::default();
        let resp = dec
          .decode_from_bytes(&o_check.wire)
          .map_err(|e| format!("httpcodec resp failed: {e}"))?;
        if resp.status_code().as_u16() != o_check.status
          || resp.reason_phrase().as_str() != o_check.reason.as_str()
        {
          return Err(String::from("httpcodec status mismatch"));
        }
        verify_ordered_headers(
          o_check.headers.len(),
          o_check.ordered_hash,
          resp
            .header()
            .fields()
            .map(|f| (f.name().as_bytes(), f.value().as_bytes())),
        )
      }),
      run: Box::new(move || {
        let mut dec = httpcodec::ResponseDecoder::<httpcodec::NoBodyDecoder>::default();
        let resp = dec
          .decode_from_bytes(black_box(wire_static))
          .expect("httpcodec resp");
        let mut acc =
          u64::from(resp.status_code().as_u16()) + resp.reason_phrase().as_str().len() as u64;
        for f in resp.header().fields() {
          acc = acc.wrapping_add(f.name().len() as u64 + f.value().len() as u64);
        }
        acc
      }),
    });
  }

  out
}

fn keep_alive_cases(get_browser: Vec<u8>) -> Vec<BenchCase> {
  let wire_static: &'static [u8] = Box::leak(get_browser.into_boxed_slice());
  let input_bytes = wire_static.len();
  let empty_fields: &[(&str, &[u8])] = &[];
  let mut out = Vec::new();

  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite1",
      workload_id: "1f_keep_alive",
      workload_label: "1f. Keep-Alive Reuse (get_browser + 204)",
      operation_group: "keep_alive_exchange",
      contender_id: "fulmar",
      input_bytes: 0,
      implementation: "Connection::new() standalone",
      is_fulmar: true,
      fulmar_variant: "conn_new",
      is_reference_floor: true,
      scope_note: "the cost of a new connection",
    },
    check: Box::new(|| {
      let c = Connection::<Server, General>::new();
      let _ = black_box(c);
      Ok(())
    }),
    run: Box::new(|| {
      let c = black_box(Connection::<Server, General>::new());
      std::mem::size_of_val(&c) as u64
    }),
  });

  {
    let mut conn = Connection::<Server, General>::new();
    let mut resp_buf = [0u8; 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1f_keep_alive",
        workload_label: "1f. Keep-Alive Reuse (get_browser + 204)",
        operation_group: "keep_alive_exchange",
        contender_id: "fulmar",
        input_bytes,
        implementation: "Reused keep-alive Connection + handle + send_response(204) (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_keepalive",
        is_reference_floor: false,
        scope_note: "one connection; reads and checks each request, writes its 204",
      },
      check: Box::new(move || {
        let mut c = Connection::<Server, General>::new();
        let mut out_buf = [0u8; 256];
        for _ in 0..3 {
          {
            let mut items = c.handle(wire_static);
            while items
              .next()
              .map_err(|e| format!("keep-alive err: {e:?}"))?
              .is_some()
            {}
          }
          let n = c
            .send_response(
              204,
              b"No Content",
              empty_fields,
              BodyPlan::None,
              &mut out_buf,
            )
            .map_err(|e| format!("send_response err: {e:?}"))?;
          if &out_buf[..n] != b"HTTP/1.1 204 No Content\r\n\r\n" {
            return Err(String::from("unexpected 204 bytes"));
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        {
          let mut items = conn.handle(black_box(wire_static));
          while items.next().expect("keepalive").is_some() {}
        }
        let n = conn
          .send_response(
            204,
            b"No Content",
            empty_fields,
            BodyPlan::None,
            &mut resp_buf,
          )
          .expect("send 204");
        black_box(&resp_buf[..n]).len() as u64
      }),
    });
  }

  {
    let mut resp_buf = [0u8; 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1f_keep_alive",
        workload_label: "1f. Keep-Alive Reuse (get_browser + 204)",
        operation_group: "keep_alive_exchange",
        contender_id: "fulmar",
        input_bytes,
        implementation: "Fresh Connection + handle + send_response(204) (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_fresh",
        is_reference_floor: false,
        scope_note: "a new connection each time; reads and checks the request, writes its 204",
      },
      check: Box::new(move || {
        let mut c = Connection::<Server, General>::new();
        let mut out_buf = [0u8; 256];
        {
          let mut items = c.handle(wire_static);
          while items
            .next()
            .map_err(|e| format!("fresh err: {e:?}"))?
            .is_some()
          {}
        }
        let n = c
          .send_response(
            204,
            b"No Content",
            empty_fields,
            BodyPlan::None,
            &mut out_buf,
          )
          .map_err(|e| format!("send_response err: {e:?}"))?;
        if &out_buf[..n] != b"HTTP/1.1 204 No Content\r\n\r\n" {
          return Err(String::from("unexpected 204 bytes"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        {
          let mut items = conn.handle(black_box(wire_static));
          while items.next().expect("fresh").is_some() {}
        }
        let n = conn
          .send_response(
            204,
            b"No Content",
            empty_fields,
            BodyPlan::None,
            &mut resp_buf,
          )
          .expect("send 204");
        black_box(&resp_buf[..n]).len() as u64
      }),
    });
  }

  out
}

fn chunked_cases(
  workload_id: &'static str,
  workload_label: &'static str,
  chunk_size: usize,
  chunk_count: usize,
) -> Vec<BenchCase> {
  let fixture = ChunkedFixture::build(chunk_size, chunk_count);
  let input_bytes = fixture.expected_payload.len();
  let exp_len = fixture.expected_payload.len();
  let exp_hash = fixture.payload_hash;
  let raw_static: &'static [u8] = Box::leak(fixture.raw_body.into_boxed_slice());
  let full_static: &'static [u8] = Box::leak(fixture.full_request.into_boxed_slice());
  let mut out = Vec::new();

  // h1-proto parse_chunk + parse_chunk_trailers_into (memspan)
  {
    let mut slots: HeaderSlots<16> = HeaderSlots::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite2",
        workload_id,
        workload_label,
        operation_group: "chunked_raw_body",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto parse_chunk + parse_chunk_trailers_into (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan_stateless_chunked",
        is_reference_floor: false,
        scope_note: "raw body; strict size lines, data ends and trailers; 1 MiB a chunk at most",
      },
      check: Box::new(move || {
        let mut s: HeaderSlots<16> = HeaderSlots::new();
        let mut pos = 0usize;
        let mut decoded = 0usize;
        let mut hash = FNV_OFFSET;
        loop {
          match parse_chunk(&raw_static[pos..], MAX_CHUNK)
            .map_err(|e| format!("h1-proto parse_chunk err: {e:?}"))?
          {
            Some(ParsedChunk::Data(slice)) => {
              let data = slice.data();
              decoded += data.len();
              hash = fnv1a_bytes(hash, data);
              pos += slice.consumed();
            }
            Some(ParsedChunk::Last(last)) => {
              pos += last.consumed();
              let tr = parse_chunk_trailers_into(&raw_static[pos..], &mut s)
                .map_err(|e| format!("h1-proto parse_chunk_trailers_into err: {e:?}"))?
                .ok_or_else(|| String::from("h1-proto trailers incomplete"))?;
              if !tr.is_empty() {
                return Err(format!("unexpected trailer count {}", tr.header_count()));
              }
              pos += tr.consumed();
              break;
            }
            None => return Err(String::from("h1-proto parse_chunk returned None")),
          }
        }
        if pos != raw_static.len() || decoded != exp_len || hash != exp_hash {
          return Err(format!(
            "h1-proto stateless chunked mismatch pos={pos}/{} len={decoded}/{exp_len} hash={hash:#x}/{exp_hash:#x}",
            raw_static.len()
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let data = black_box(raw_static);
        let mut pos = 0usize;
        let mut total = 0u64;
        loop {
          match parse_chunk(&data[pos..], MAX_CHUNK).expect("parse_chunk") {
            Some(ParsedChunk::Data(slice)) => {
              let chunk = slice.data();
              total = total
                .wrapping_add(chunk.len() as u64)
                .wrapping_add(u64::from(chunk[0]));
              pos += slice.consumed();
            }
            Some(ParsedChunk::Last(last)) => {
              pos += last.consumed();
              let tr = parse_chunk_trailers_into(&data[pos..], &mut slots)
                .expect("parse_chunk_trailers_into")
                .expect("complete trailers");
              pos += tr.consumed();
              break;
            }
            None => panic!("parse_chunk returned None"),
          }
        }
        total ^ pos as u64
      }),
    });
  }

  // h1-proto parse_chunk_size (memspan)
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite2",
      workload_id,
      workload_label,
      operation_group: "chunked_size_line",
      contender_id: "fulmar",
      input_bytes,
      implementation: "h1-proto parse_chunk_size (memspan)",
      is_fulmar: true,
      fulmar_variant: "memspan_chunk_size",
      is_reference_floor: false,
      scope_note: "size lines only, strictly; the data CRLF is not looked at",
    },
    check: Box::new(move || {
      let mut pos = 0usize;
      let mut decoded = 0usize;
      let mut hash = FNV_OFFSET;
      loop {
        let ps = parse_chunk_size(&raw_static[pos..])
          .map_err(|e| format!("h1-proto parse_chunk_size err: {e:?}"))?
          .ok_or_else(|| String::from("h1-proto parse_chunk_size returned None"))?;
        pos += ps.consumed();
        if ps.is_last() {
          if raw_static.get(pos..pos + 2) != Some(b"\r\n") {
            return Err(String::from("missing final CRLF"));
          }
          pos += 2;
          break;
        }
        let sz = ps.size() as usize;
        let chunk = raw_static
          .get(pos..pos + sz)
          .ok_or_else(|| String::from("truncated chunk"))?;
        hash = fnv1a_bytes(hash, chunk);
        decoded += sz;
        pos += sz;
        if raw_static.get(pos..pos + 2) != Some(b"\r\n") {
          return Err(String::from("missing chunk CRLF"));
        }
        pos += 2;
      }
      if pos != raw_static.len() || decoded != exp_len || hash != exp_hash {
        return Err(format!(
          "h1-proto parse_chunk_size mismatch pos={pos}/{} len={decoded}/{exp_len} hash={hash:#x}/{exp_hash:#x}",
          raw_static.len()
        ));
      }
      Ok(())
    }),
    run: Box::new(move || {
      let data = black_box(raw_static);
      let mut pos = 0usize;
      let mut total = 0u64;
      loop {
        let ps = parse_chunk_size(&data[pos..])
          .expect("parse_chunk_size")
          .expect("complete chunk size");
        pos += ps.consumed();
        if ps.is_last() {
          pos += 2;
          break;
        }
        let sz = ps.size() as usize;
        let chunk = &data[pos..pos + sz];
        total = total
          .wrapping_add(sz as u64)
          .wrapping_add(u64::from(chunk[0]));
        pos += sz + 2;
      }
      total ^ pos as u64
    }),
  });

  // h1-proto Connection::handle head+chunked (memspan)
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite2",
      workload_id,
      workload_label,
      operation_group: "chunked_full_request",
      contender_id: "fulmar",
      input_bytes,
      implementation: "h1-proto Connection::handle head+chunked (memspan)",
      is_fulmar: true,
      fulmar_variant: "memspan",
      is_reference_floor: false,
      scope_note: "POST head and body through the connection; strict",
    },
    check: Box::new(move || {
      let mut conn = Connection::<Server, General>::new();
      let mut items = conn.handle(full_static);
      let mut decoded = 0usize;
      let mut hash = FNV_OFFSET;
      let mut done = false;
      while let Some(item) = items
        .next()
        .map_err(|e| format!("h1-proto chunked err: {e:?}"))?
      {
        match item {
          Item::BodyChunk { data, .. } => {
            decoded += data.len();
            hash = fnv1a_bytes(hash, data);
          }
          Item::ExchangeComplete { .. } => done = true,
          _ => {}
        }
      }
      if !done || decoded != exp_len || hash != exp_hash {
        return Err(format!(
          "h1-proto chunked mismatch done={done} len={decoded}/{exp_len} hash={hash:#x}/{exp_hash:#x}"
        ));
      }
      Ok(())
    }),
    run: Box::new(move || {
      let mut conn = Connection::<Server, General>::new();
      let mut items = conn.handle(black_box(full_static));
      let mut total = 0u64;
      while let Some(item) = items.next().expect("chunked") {
        if let Item::BodyChunk { data, .. } = item {
          total = total
            .wrapping_add(data.len() as u64)
            .wrapping_add(u64::from(data[0]));
        }
      }
      total
    }),
  });

  // httparse::parse_chunk_size (default binary)
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite2",
      workload_id,
      workload_label,
      operation_group: "chunked_size_line",
      contender_id: "httparse",
      input_bytes,
      implementation: "httparse::parse_chunk_size (default binary)",
      is_fulmar: false,
      fulmar_variant: "",
      is_reference_floor: false,
      scope_note: "size lines only; the data CRLF is not looked at",
    },
    check: Box::new(move || {
      let mut pos = 0usize;
      let mut decoded = 0usize;
      let mut hash = FNV_OFFSET;
      loop {
        match httparse::parse_chunk_size(&raw_static[pos..]) {
          Ok(httparse::Status::Complete((next, size))) => {
            pos += next;
            let sz = size as usize;
            if sz == 0 {
              pos += 2;
              break;
            }
            let chunk = &raw_static[pos..pos + sz];
            hash = fnv1a_bytes(hash, chunk);
            decoded += sz;
            pos += sz + 2;
          }
          other => return Err(format!("httparse chunk failed: {other:?}")),
        }
      }
      if pos != raw_static.len() || decoded != exp_len || hash != exp_hash {
        return Err(String::from("httparse chunk mismatch"));
      }
      Ok(())
    }),
    run: Box::new(move || {
      let data = black_box(raw_static);
      let mut pos = 0usize;
      let mut total = 0u64;
      loop {
        match httparse::parse_chunk_size(&data[pos..]) {
          Ok(httparse::Status::Complete((next, size))) => {
            pos += next;
            let sz = size as usize;
            if sz == 0 {
              pos += 2;
              break;
            }
            let chunk = &data[pos..pos + sz];
            total = total
              .wrapping_add(sz as u64)
              .wrapping_add(u64::from(chunk[0]));
            pos += sz + 2;
          }
          other => panic!("httparse chunk failed: {other:?}"),
        }
      }
      total ^ pos as u64
    }),
  });

  // picohttpparser-sys phr_decode_chunked (incl memcpy)
  {
    let mut scratch = vec![0u8; raw_static.len()];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite2",
        workload_id,
        workload_label,
        operation_group: "chunked_raw_body_copy",
        contender_id: "picohttpparser-sys",
        input_bytes,
        implementation: "picohttpparser-sys phr_decode_chunked (incl memcpy)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "whole body in place, on a copy; takes a bare LF",
      },
      check: Box::new(move || {
        let mut buf = raw_static.to_vec();
        let mut bufsz: libc::size_t = buf.len();
        // SAFETY: `phr_chunked_decoder` is a C POD struct documented to be zero-initialized.
        let mut dec: picohttpparser_sys::phr_chunked_decoder = unsafe { std::mem::zeroed() };
        dec.consume_trailer = 1;
        // SAFETY: `dec` and `buf` are valid mutable buffers of length `bufsz`.
        let rc = unsafe {
          picohttpparser_sys::phr_decode_chunked(
            &mut dec,
            buf.as_mut_ptr().cast::<libc::c_char>(),
            &mut bufsz,
          )
        };
        if rc != 0
          || bufsz != exp_len
          || bench_common::fixtures::fnv1a_slice(&buf[..bufsz]) != exp_hash
        {
          return Err(format!(
            "pico chunked mismatch rc={rc} bufsz={bufsz}/{exp_len}"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        scratch.copy_from_slice(black_box(raw_static));
        let mut bufsz: libc::size_t = scratch.len();
        // SAFETY: Zero-initialized POD struct per picohttpparser C contract.
        let mut dec: picohttpparser_sys::phr_chunked_decoder = unsafe { std::mem::zeroed() };
        dec.consume_trailer = 1;
        // SAFETY: Valid mutable buffer `scratch` with exact length `bufsz`.
        let rc = unsafe {
          picohttpparser_sys::phr_decode_chunked(
            &mut dec,
            scratch.as_mut_ptr().cast::<libc::c_char>(),
            &mut bufsz,
          )
        };
        assert_eq!(rc, 0, "pico chunked failed: {rc}");
        let out_slice = black_box(&scratch[..bufsz]);
        out_slice.len() as u64 ^ u64::from(out_slice[0])
      }),
    });
  }

  // simoom-http1 BodyDecoder::chunked
  {
    let lim = simoom_http1::Limits::default();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite2",
        workload_id,
        workload_label,
        operation_group: "chunked_raw_body",
        contender_id: "simoom-http1",
        input_bytes,
        implementation: "simoom-http1 BodyDecoder::chunked",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "whole body; strict, with bounds on extensions and trailers",
      },
      check: Box::new(move || {
        let mut dec = simoom_http1::BodyDecoder::new(simoom_http1::Framing::Chunked, &lim);
        let mut pos = 0usize;
        let mut decoded = 0usize;
        let mut hash = FNV_OFFSET;
        loop {
          let (used, ev) = dec
            .decode(&raw_static[pos..])
            .map_err(|e| format!("simoom chunked err: {e:?}"))?;
          pos += used;
          match ev {
            simoom_http1::BodyEvent::Data(d) => {
              decoded += d.len();
              hash = fnv1a_bytes(hash, d);
            }
            simoom_http1::BodyEvent::End(_) => break,
            simoom_http1::BodyEvent::NeedMore => return Err(String::from("simoom NeedMore")),
          }
        }
        if pos != raw_static.len() || decoded != exp_len || hash != exp_hash {
          return Err(String::from("simoom chunked mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let data = black_box(raw_static);
        let mut dec = simoom_http1::BodyDecoder::new(simoom_http1::Framing::Chunked, &lim);
        let mut pos = 0usize;
        let mut total = 0u64;
        loop {
          let (used, ev) = dec.decode(&data[pos..]).expect("simoom chunked");
          pos += used;
          match ev {
            simoom_http1::BodyEvent::Data(d) => {
              total = total
                .wrapping_add(d.len() as u64)
                .wrapping_add(u64::from(d[0]));
            }
            simoom_http1::BodyEvent::End(_) => break,
            simoom_http1::BodyEvent::NeedMore => panic!("simoom NeedMore"),
          }
        }
        total ^ pos as u64
      }),
    });
  }

  // verilith-http ChunkedDecoder (incl memcpy)
  {
    let mut scratch = vec![0u8; raw_static.len()];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite2",
        workload_id,
        workload_label,
        operation_group: "chunked_raw_body_copy",
        contender_id: "verilith-http",
        input_bytes,
        implementation: "verilith-http ChunkedDecoder (incl memcpy)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "whole body in place, on a copy; strict CRLF",
      },
      check: Box::new(move || {
        let mut buf = raw_static.to_vec();
        let mut dec = verilith_http::ChunkedDecoder::new();
        match dec.decode(&mut buf) {
          Ok(verilith_http::Chunked::Done { out: n, rest: 0 }) => {
            if n != exp_len || bench_common::fixtures::fnv1a_slice(&buf[..n]) != exp_hash {
              return Err(format!("verilith chunked mismatch len={n}/{exp_len}"));
            }
            Ok(())
          }
          other => Err(format!("verilith chunked unexpected: {other:?}")),
        }
      }),
      run: Box::new(move || {
        scratch.copy_from_slice(black_box(raw_static));
        let mut dec = verilith_http::ChunkedDecoder::new();
        match dec.decode(&mut scratch) {
          Ok(verilith_http::Chunked::Done { out: n, rest: 0 }) => {
            let out_slice = black_box(&scratch[..n]);
            out_slice.len() as u64 ^ u64::from(out_slice[0])
          }
          other => panic!("verilith chunked failed: {other:?}"),
        }
      }),
    });
  }

  // chunked_transfer::Decoder
  {
    let mut scratch = vec![0u8; exp_len + 1];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite2",
        workload_id,
        workload_label,
        operation_group: "chunked_raw_body_copy",
        contender_id: "chunked_transfer",
        input_bytes,
        implementation: "chunked_transfer::Decoder",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "whole body copied out through std::io::Read",
      },
      check: Box::new(move || {
        let mut dec = chunked_transfer::Decoder::new(raw_static);
        let mut buf = vec![0u8; exp_len + 1];
        let mut written = 0usize;
        loop {
          let n = dec
            .read(&mut buf[written..])
            .map_err(|e| format!("chunked_transfer err: {e}"))?;
          if n == 0 {
            break;
          }
          written += n;
        }
        if written != exp_len || bench_common::fixtures::fnv1a_slice(&buf[..written]) != exp_hash {
          return Err(format!("chunked_transfer mismatch {written}/{exp_len}"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut dec = chunked_transfer::Decoder::new(black_box(raw_static));
        let mut written = 0usize;
        loop {
          let n = dec.read(&mut scratch[written..]).expect("chunked_transfer");
          if n == 0 {
            break;
          }
          written += n;
        }
        assert_eq!(written, exp_len, "chunked_transfer decoded length mismatch");
        let out_slice = black_box(&scratch[..written]);
        out_slice.len() as u64 ^ u64::from(out_slice[0])
      }),
    });
  }

  // httpcodec BodyDecoder (alloc Vec)
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite2",
      workload_id,
      workload_label,
      operation_group: "chunked_full_request_owned",
      contender_id: "httpcodec",
      input_bytes,
      implementation: "httpcodec BodyDecoder (alloc Vec)",
      is_fulmar: false,
      fulmar_variant: "",
      is_reference_floor: false,
      scope_note: "POST head and body into an owned Vec",
    },
    check: Box::new(move || {
      let opts = httpcodec::DecodeOptions {
        max_start_line_size: 1024 * 1024,
        max_header_size: 1024 * 1024,
      };
      let mut dec = httpcodec::RequestDecoder::with_options(
        httpcodec::BodyDecoder::<RemainingBytesDecoder>::default(),
        opts,
      );
      let req = dec
        .decode_from_bytes(full_static)
        .map_err(|e| format!("httpcodec chunked err: {e}"))?;
      let body = req.body();
      if body.len() != exp_len || bench_common::fixtures::fnv1a_slice(body) != exp_hash {
        return Err(format!(
          "httpcodec chunked mismatch len={}/{exp_len}",
          body.len()
        ));
      }
      Ok(())
    }),
    run: Box::new(move || {
      let opts = httpcodec::DecodeOptions {
        max_start_line_size: 1024 * 1024,
        max_header_size: 1024 * 1024,
      };
      let mut dec = httpcodec::RequestDecoder::with_options(
        httpcodec::BodyDecoder::<RemainingBytesDecoder>::default(),
        opts,
      );
      let req = dec
        .decode_from_bytes(black_box(full_static))
        .expect("httpcodec chunked");
      let body = black_box(req.body().as_slice());
      body.len() as u64
    }),
  });

  out
}

fn encode_req_cases(
  workload_id: &'static str,
  workload_label: &'static str,
  oracle: RequestOracle,
) -> Vec<BenchCase> {
  let expected_wire: &'static [u8] = Box::leak(oracle.wire.clone().into_boxed_slice());
  let input_bytes = expected_wire.len();
  let owned_headers: &'static [(String, Vec<u8>)] =
    Box::leak(oracle.headers.clone().into_boxed_slice());
  let str_pairs: &'static [(&'static str, &'static [u8])] = Box::leak(
    owned_headers
      .iter()
      .map(|(k, v)| (k.as_str(), v.as_slice()))
      .collect::<Vec<_>>()
      .into_boxed_slice(),
  );
  let str_str_pairs: &'static [(&'static str, &'static str)] = Box::leak(
    owned_headers
      .iter()
      .map(|(k, v)| (k.as_str(), std::str::from_utf8(v).expect("utf8 header val")))
      .collect::<Vec<_>>()
      .into_boxed_slice(),
  );
  let byte_pairs: &'static [(&'static [u8], &'static [u8])] = Box::leak(
    owned_headers
      .iter()
      .map(|(k, v)| (k.as_bytes(), v.as_slice()))
      .collect::<Vec<_>>()
      .into_boxed_slice(),
  );
  let method: &'static str = Box::leak(oracle.method.clone().into_boxed_str());
  let target: &'static str = Box::leak(oracle.target.clone().into_boxed_str());
  let mut out = Vec::new();

  // BytesMut raw slice writer (zero-validation floor)
  {
    let mut buf = BytesMut::with_capacity(input_bytes + 256);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite3",
        workload_id,
        workload_label,
        operation_group: "head_encode",
        contender_id: "bytes-raw-floor",
        input_bytes,
        implementation: "BytesMut raw slice writer",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: true,
        scope_note: "copies bytes, validates nothing: the floor",
      },
      check: Box::new(move || {
        let mut b = BytesMut::with_capacity(input_bytes + 256);
        b.put_slice(method.as_bytes());
        b.put_u8(b' ');
        b.put_slice(target.as_bytes());
        b.put_slice(b" HTTP/1.1\r\n");
        for &(k, v) in byte_pairs {
          b.put_slice(k);
          b.put_slice(b": ");
          b.put_slice(v);
          b.put_slice(b"\r\n");
        }
        b.put_slice(b"\r\n");
        if b.as_ref() != expected_wire {
          return Err(String::from("BytesMut output mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        buf.clear();
        buf.put_slice(black_box(method).as_bytes());
        buf.put_u8(b' ');
        buf.put_slice(target.as_bytes());
        buf.put_slice(b" HTTP/1.1\r\n");
        for &(k, v) in byte_pairs {
          buf.put_slice(k);
          buf.put_slice(b": ");
          buf.put_slice(v);
          buf.put_slice(b"\r\n");
        }
        buf.put_slice(b"\r\n");
        black_box(buf.as_ref()).len() as u64
      }),
    });
  }

  // h1-proto open_request (memspan)
  {
    let mut out_buf = vec![0u8; input_bytes + 1024];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite3",
        workload_id,
        workload_label,
        operation_group: "head_encode",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto open_request (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan",
        is_reference_floor: false,
        scope_note: "validates method, target and every field",
      },
      check: Box::new(move || {
        let mut b = vec![0u8; input_bytes + 1024];
        let mut conn = Connection::<Client, General>::new();
        let n = conn
          .open_request(
            method,
            &Target::Origin {
              path_and_query: target,
            },
            str_pairs,
            BodyPlan::None,
            &mut b,
          )
          .map_err(|e| format!("open_request err: {e:?}"))?;
        if &b[..n] != expected_wire {
          return Err(format!("h1-proto encode mismatch len {n} vs {input_bytes}"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Client, General>::new();
        let n = conn
          .open_request(
            black_box(method),
            &Target::Origin {
              path_and_query: target,
            },
            str_pairs,
            BodyPlan::None,
            &mut out_buf,
          )
          .expect("open_request");
        black_box(&out_buf[..n]).len() as u64
      }),
    });
  }

  // simoom-http1 HeadWriter (reused Vec)
  {
    let mut vec_buf = Vec::with_capacity(input_bytes + 256);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite3",
        workload_id,
        workload_label,
        operation_group: "head_encode",
        contender_id: "simoom-http1",
        input_bytes,
        implementation: "simoom-http1 HeadWriter (reused Vec)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "validates method, target bytes and fields",
      },
      check: Box::new(move || {
        let mut b = Vec::with_capacity(input_bytes + 256);
        let mut w =
          simoom_http1::write::HeadWriter::request(&mut b, method.as_bytes(), target.as_bytes())
            .map_err(|e| format!("simoom write err: {e:?}"))?;
        for &(k, v) in byte_pairs {
          w.header(k, v)
            .map_err(|e| format!("simoom header err: {e:?}"))?;
        }
        w.finish();
        if b.as_slice() != expected_wire {
          return Err(String::from("simoom encode mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        vec_buf.clear();
        let mut w = simoom_http1::write::HeadWriter::request(
          &mut vec_buf,
          black_box(method).as_bytes(),
          target.as_bytes(),
        )
        .expect("simoom req");
        for &(k, v) in byte_pairs {
          w.header(k, v).expect("simoom hdr");
        }
        w.finish();
        black_box(vec_buf.as_slice()).len() as u64
      }),
    });
  }

  // httpcodec RequestEncoder (unranked reference: HeaderField::new rejects SP 0x20)
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite3",
      workload_id,
      workload_label,
      operation_group: "head_encode",
      contender_id: "httpcodec",
      input_bytes,
      implementation: "httpcodec RequestEncoder",
      is_fulmar: false,
      fulmar_variant: "",
      is_reference_floor: true,
      scope_note: "new_unchecked, since HeaderField::new refuses a space: no validation, unranked",
    },
    check: Box::new(move || {
      let mut req = httpcodec::Request::new(
        httpcodec::Method::new(method).map_err(|e| format!("method: {e}"))?,
        httpcodec::RequestTarget::new(target).map_err(|e| format!("target: {e}"))?,
        httpcodec::HttpVersion::V1_1,
        (),
      );
      {
        let mut hm = req.header_mut();
        for &(k, v) in str_str_pairs {
          // SAFETY: `HeaderField::new_unchecked` only skips `is_vchar` (which rejects spaces
          // in httpcodec 0.2.3); `k` and `v` are valid UTF-8 HTTP header strings from the fixture.
          hm.add_field(unsafe { httpcodec::HeaderField::new_unchecked(k, v) });
        }
      }
      let mut enc = httpcodec::RequestEncoder::new(httpcodec::NoBodyEncoder);
      let encoded = enc
        .encode_into_bytes(req)
        .map_err(|e| format!("httpcodec encode: {e}"))?;
      if encoded.as_slice() != expected_wire {
        return Err(format!(
          "httpcodec encode mismatch len {} vs {input_bytes}",
          encoded.len()
        ));
      }
      Ok(())
    }),
    run: Box::new(move || {
      let mut req = httpcodec::Request::new(
        httpcodec::Method::new(black_box(method)).expect("method"),
        httpcodec::RequestTarget::new(target).expect("target"),
        httpcodec::HttpVersion::V1_1,
        (),
      );
      {
        let mut hm = req.header_mut();
        for &(k, v) in str_str_pairs {
          // SAFETY: Fixture header names and values are validated UTF-8 HTTP fields.
          hm.add_field(unsafe { httpcodec::HeaderField::new_unchecked(k, v) });
        }
      }
      let mut enc = httpcodec::RequestEncoder::new(httpcodec::NoBodyEncoder);
      let encoded = enc.encode_into_bytes(req).expect("httpcodec encode");
      black_box(encoded.as_slice()).len() as u64
    }),
  });

  // http::Request + BytesMut writer
  {
    let o_check = oracle;
    let mut buf = BytesMut::with_capacity(input_bytes + 256);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite3",
        workload_id,
        workload_label,
        operation_group: "head_encode_owned",
        contender_id: "http",
        input_bytes,
        implementation: "http::Request + BytesMut writer",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "validates into an owned HeaderMap, then written by hand",
      },
      check: Box::new(move || {
        let mut builder = http::Request::builder()
          .method(method)
          .uri(target)
          .version(http::Version::HTTP_11);
        for &(k, v) in str_pairs {
          builder = builder.header(k, v);
        }
        let req = builder
          .body(())
          .map_err(|e| format!("http::Request: {e}"))?;
        let mut b = BytesMut::with_capacity(input_bytes + 256);
        b.put_slice(req.method().as_str().as_bytes());
        b.put_u8(b' ');
        b.put_slice(
          req
            .uri()
            .path_and_query()
            .expect("origin-form target")
            .as_str()
            .as_bytes(),
        );
        b.put_slice(b" HTTP/1.1\r\n");
        for (k, v) in req.headers() {
          b.put_slice(k.as_str().as_bytes());
          b.put_slice(b": ");
          b.put_slice(v.as_bytes());
          b.put_slice(b"\r\n");
        }
        b.put_slice(b"\r\n");
        let parsed = RequestOracle::from_wire(b.to_vec());
        if parsed.method != o_check.method
          || parsed.target != o_check.target
          || parsed.headers.len() != o_check.headers.len()
          || parsed.bag_xor != o_check.bag_xor
          || parsed.bag_sum != o_check.bag_sum
          || b.len() != input_bytes
        {
          return Err(String::from("http::Request serialized mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut builder = http::Request::builder()
          .method(black_box(method))
          .uri(target)
          .version(http::Version::HTTP_11);
        for &(k, v) in str_pairs {
          builder = builder.header(k, v);
        }
        let req = builder.body(()).expect("http::Request");
        buf.clear();
        buf.put_slice(req.method().as_str().as_bytes());
        buf.put_u8(b' ');
        buf.put_slice(
          req
            .uri()
            .path_and_query()
            .expect("origin-form target")
            .as_str()
            .as_bytes(),
        );
        buf.put_slice(b" HTTP/1.1\r\n");
        for (k, v) in req.headers() {
          buf.put_slice(k.as_str().as_bytes());
          buf.put_slice(b": ");
          buf.put_slice(v.as_bytes());
          buf.put_slice(b"\r\n");
        }
        buf.put_slice(b"\r\n");
        black_box(buf.as_ref()).len() as u64
      }),
    });
  }

  out
}

fn encode_resp_cases(oracle: ResponseOracle) -> Vec<BenchCase> {
  let expected_wire: &'static [u8] = Box::leak(oracle.wire.clone().into_boxed_slice());
  let input_bytes = expected_wire.len();
  let owned_headers: &'static [(String, Vec<u8>)] = Box::leak(oracle.headers.into_boxed_slice());
  let str_pairs: &'static [(&'static str, &'static [u8])] = Box::leak(
    owned_headers
      .iter()
      .map(|(k, v)| (k.as_str(), v.as_slice()))
      .collect::<Vec<_>>()
      .into_boxed_slice(),
  );
  let str_str_pairs: &'static [(&'static str, &'static str)] = Box::leak(
    owned_headers
      .iter()
      .map(|(k, v)| (k.as_str(), std::str::from_utf8(v).expect("utf8 header val")))
      .collect::<Vec<_>>()
      .into_boxed_slice(),
  );
  let byte_pairs: &'static [(&'static [u8], &'static [u8])] = Box::leak(
    owned_headers
      .iter()
      .map(|(k, v)| (k.as_bytes(), v.as_slice()))
      .collect::<Vec<_>>()
      .into_boxed_slice(),
  );
  let code = oracle.status;
  let reason_str: &'static str = Box::leak(oracle.reason.into_boxed_str());
  let reason_bytes: &'static [u8] = reason_str.as_bytes();
  let length = oracle.content_length;
  let mut out = Vec::new();

  // BytesMut raw slice writer
  {
    let mut buf = BytesMut::with_capacity(input_bytes + 256);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite3",
        workload_id: "3c_encode_response",
        workload_label: "3c. Head Encode response (471 B, 12h)",
        operation_group: "head_encode",
        contender_id: "bytes-raw-floor",
        input_bytes,
        implementation: "BytesMut raw slice writer",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: true,
        scope_note: "copies bytes, validates nothing: the floor",
      },
      check: Box::new(move || {
        let mut b = BytesMut::with_capacity(input_bytes + 256);
        b.put_slice(b"HTTP/1.1 200 ");
        b.put_slice(reason_bytes);
        b.put_slice(b"\r\n");
        for &(k, v) in byte_pairs {
          b.put_slice(k);
          b.put_slice(b": ");
          b.put_slice(v);
          b.put_slice(b"\r\n");
        }
        b.put_slice(b"\r\n");
        if b.as_ref() != expected_wire {
          return Err(String::from("BytesMut resp mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        buf.clear();
        buf.put_slice(b"HTTP/1.1 200 ");
        buf.put_slice(black_box(reason_bytes));
        buf.put_slice(b"\r\n");
        for &(k, v) in byte_pairs {
          buf.put_slice(k);
          buf.put_slice(b": ");
          buf.put_slice(v);
          buf.put_slice(b"\r\n");
        }
        buf.put_slice(b"\r\n");
        black_box(buf.as_ref()).len() as u64
      }),
    });
  }

  // h1-proto send_response (memspan)
  {
    let mut out_buf = vec![0u8; input_bytes + 1024];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite3",
        workload_id: "3c_encode_response",
        workload_label: "3c. Head Encode response (471 B, 12h)",
        operation_group: "head_encode_exchange",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto send_response (memspan)",
        is_fulmar: true,
        fulmar_variant: "memspan",
        is_reference_floor: false,
        scope_note: "validates every field; reads a minimal GET first",
      },
      check: Box::new(move || {
        let mut b = vec![0u8; input_bytes + 1024];
        let mut conn = Connection::<Server, General>::new();
        {
          let mut items = conn.handle(MINIMAL_REQUEST);
          while items
            .next()
            .map_err(|e| format!("minimal req err: {e:?}"))?
            .is_some()
          {}
        }
        let n = conn
          .send_response(
            code,
            reason_bytes,
            str_pairs,
            BodyPlan::ContentLength(length),
            &mut b,
          )
          .map_err(|e| format!("send_response err: {e:?}"))?;
        if &b[..n] != expected_wire {
          return Err(format!(
            "h1-proto resp encode mismatch len {n} vs {input_bytes}"
          ));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        {
          let mut items = conn.handle(MINIMAL_REQUEST);
          while items.next().expect("minimal req").is_some() {}
        }
        let n = conn
          .send_response(
            black_box(code),
            reason_bytes,
            str_pairs,
            BodyPlan::ContentLength(length),
            &mut out_buf,
          )
          .expect("send_response");
        black_box(&out_buf[..n]).len() as u64
      }),
    });
  }

  // simoom-http1 HeadWriter::response
  {
    let mut vec_buf = Vec::with_capacity(input_bytes + 256);
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite3",
        workload_id: "3c_encode_response",
        workload_label: "3c. Head Encode response (471 B, 12h)",
        operation_group: "head_encode",
        contender_id: "simoom-http1",
        input_bytes,
        implementation: "simoom-http1 HeadWriter::response",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "validates fields",
      },
      check: Box::new(move || {
        let mut b = Vec::with_capacity(input_bytes + 256);
        let mut w = simoom_http1::write::HeadWriter::response(&mut b, code);
        for &(k, v) in byte_pairs {
          if k.eq_ignore_ascii_case(b"content-length") {
            w.content_length(length);
          } else {
            w.header(k, v)
              .map_err(|e| format!("simoom resp header err: {e:?}"))?;
          }
        }
        w.finish();
        if b.as_slice() != expected_wire {
          return Err(String::from("simoom resp encode mismatch"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        vec_buf.clear();
        let mut w = simoom_http1::write::HeadWriter::response(&mut vec_buf, black_box(code));
        for &(k, v) in byte_pairs {
          if k.eq_ignore_ascii_case(b"content-length") {
            w.content_length(length);
          } else {
            w.header(k, v).expect("simoom hdr");
          }
        }
        w.finish();
        black_box(vec_buf.as_slice()).len() as u64
      }),
    });
  }

  // httpcodec ResponseEncoder (unranked reference: HeaderField::new rejects SP 0x20)
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite3",
      workload_id: "3c_encode_response",
      workload_label: "3c. Head Encode response (471 B, 12h)",
      operation_group: "head_encode",
      contender_id: "httpcodec",
      input_bytes,
      implementation: "httpcodec ResponseEncoder",
      is_fulmar: false,
      fulmar_variant: "",
      is_reference_floor: true,
      scope_note: "new_unchecked, since HeaderField::new refuses a space: no validation, unranked",
    },
    check: Box::new(move || {
      let mut resp = httpcodec::Response::new(
        httpcodec::HttpVersion::V1_1,
        httpcodec::StatusCode::new(code).map_err(|e| format!("code: {e}"))?,
        httpcodec::ReasonPhrase::new(reason_str).map_err(|e| format!("reason: {e}"))?,
        (),
      );
      {
        let mut hm = resp.header_mut();
        for &(k, v) in str_str_pairs {
          // SAFETY: Fixture header names and values are validated UTF-8 HTTP fields.
          hm.add_field(unsafe { httpcodec::HeaderField::new_unchecked(k, v) });
        }
      }
      let mut enc = httpcodec::ResponseEncoder::new(httpcodec::NoBodyEncoder);
      let encoded = enc
        .encode_into_bytes(resp)
        .map_err(|e| format!("httpcodec resp encode: {e}"))?;
      if encoded.as_slice() != expected_wire {
        return Err(format!(
          "httpcodec resp encode mismatch len {} vs {input_bytes}",
          encoded.len()
        ));
      }
      Ok(())
    }),
    run: Box::new(move || {
      let mut resp = httpcodec::Response::new(
        httpcodec::HttpVersion::V1_1,
        httpcodec::StatusCode::new(black_box(code)).expect("code"),
        httpcodec::ReasonPhrase::new(reason_str).expect("reason"),
        (),
      );
      {
        let mut hm = resp.header_mut();
        for &(k, v) in str_str_pairs {
          // SAFETY: Fixture header names and values are validated UTF-8 HTTP fields.
          hm.add_field(unsafe { httpcodec::HeaderField::new_unchecked(k, v) });
        }
      }
      let mut enc = httpcodec::ResponseEncoder::new(httpcodec::NoBodyEncoder);
      let encoded = enc.encode_into_bytes(resp).expect("httpcodec resp encode");
      black_box(encoded.as_slice()).len() as u64
    }),
  });

  out
}

pub fn build_cases() -> Vec<BenchCase> {
  let get_browser = RequestOracle::from_wire(normalize_crlf_head(GET_BROWSER_SRC));
  let req_fields = RequestOracle::from_wire(normalize_crlf_head(REQUEST_FIELDS_SRC));
  let response = ResponseOracle::from_wire(normalize_crlf_head(RESPONSE_SRC));
  let classic = RequestOracle::from_wire(CLASSIC_HTTPARSE.to_vec());
  let minimal = RequestOracle::from_wire(MINIMAL_API_GET.to_vec());

  let mut cases = Vec::new();
  cases.extend(req_cases(
    "1a_get_browser",
    "1a. get_browser (658 B, 14h)",
    get_browser.clone(),
  ));
  cases.extend(req_cases(
    "1b_request_fields",
    "1b. request_fields (4,096 B, 40h)",
    req_fields.clone(),
  ));
  cases.extend(resp_cases(response.clone()));
  cases.extend(req_cases(
    "1d_classic_httparse",
    "1d. Classic httparse (720 B, 9h)",
    classic,
  ));
  cases.extend(req_cases(
    "1e_minimal_api_get",
    "1e. Minimal API GET (110 B, 4h)",
    minimal,
  ));
  cases.extend(keep_alive_cases(get_browser.wire.clone()));
  cases.extend(chunked_cases(
    "2a_chunked_4k",
    "2a. Chunked 4 KiB (64x64 B)",
    64,
    64,
  ));
  cases.extend(chunked_cases(
    "2b_chunked_64k",
    "2b. Chunked 64 KiB (16x4 KiB)",
    4096,
    16,
  ));
  cases.extend(encode_req_cases(
    "3a_encode_get_browser",
    "3a. Head Encode get_browser (658 B, 14h)",
    get_browser,
  ));
  cases.extend(encode_req_cases(
    "3b_encode_request_fields",
    "3b. Head Encode request_fields (4,096 B, 40h)",
    req_fields,
  ));
  cases.extend(encode_resp_cases(response));
  cases.extend(varied::cases());
  cases
}
