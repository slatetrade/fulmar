//! Isolated pure-SWAR `h1-proto` benchmark suite (`default-features = false`,
//! `std` feature only — zero `memspan` dependency in the Cargo graph).

use std::collections::BTreeMap;
use std::hint::black_box;

use bench_common::fixtures::{
  CLASSIC_HTTPARSE, ChunkedFixture, FNV_OFFSET, GET_BROWSER_SRC, MINIMAL_API_GET, MINIMAL_REQUEST,
  REQUEST_FIELDS_SRC, RESPONSE_SRC, RequestOracle, ResponseOracle, fnv1a_bytes,
  hash_header_ordered, normalize_crlf_head,
};
use bench_common::{BenchCase, BuildProvenance, CaseMeta};
use h1_proto::{
  BodyPlan, Client, Connection, General, HeaderSlots, Item, ParseOptions, ParsedChunk, Server,
  StartLine, Target, Version, parse_chunk, parse_chunk_size, parse_chunk_trailers_into,
  parse_request_head_into, parse_response_head_into,
};

pub fn build_provenance() -> BuildProvenance {
  bench_common::crate_build_provenance!("none", "none")
}

pub fn crate_versions() -> BTreeMap<&'static str, &'static str> {
  let mut m = BTreeMap::new();
  m.insert("h1-proto-swar", "workspace (std, no memspan)");
  m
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

fn check_slots_req(oracle: &RequestOracle, opts: ParseOptions) -> Result<(), String> {
  let mut slots: HeaderSlots<64> = HeaderSlots::new();
  let head = parse_request_head_into(&oracle.wire, &mut slots, opts)
    .map_err(|e| format!("parse_request_head_into err: {e:?}"))?
    .ok_or_else(|| String::from("parse_request_head_into returned None"))?;
  if head.consumed() != oracle.wire.len() {
    return Err(format!(
      "consumed {} != {}",
      head.consumed(),
      oracle.wire.len()
    ));
  }
  let rl = head.request_line();
  if rl.method != oracle.method.as_str() {
    return Err(format!("method {} != {}", rl.method, oracle.method));
  }
  if target_bytes(rl.target) != oracle.target.as_bytes() {
    return Err(format!("target mismatch vs {}", oracle.target));
  }
  if version_minor(rl.version) != oracle.minor_version {
    return Err(String::from("minor version mismatch"));
  }
  if head.header_count() != oracle.headers.len() {
    return Err(format!(
      "headers {} != {}",
      head.header_count(),
      oracle.headers.len()
    ));
  }
  let mut h = FNV_OFFSET;
  for f in head.headers() {
    h = hash_header_ordered(h, f.name_bytes(), f.value());
  }
  if h != oracle.ordered_hash {
    return Err(format!("hash {h:#x} != {:#x}", oracle.ordered_hash));
  }
  Ok(())
}

fn check_conn_req(oracle: &RequestOracle) -> Result<(), String> {
  let mut conn = Connection::<Server, General>::new();
  let mut items = conn.handle(&oracle.wire);
  match items.next() {
    Ok(Some(Item::Head {
      view,
      line: StartLine::Request(rl),
      ..
    })) => {
      if rl.method != oracle.method.as_str() {
        return Err(format!("method {} != {}", rl.method, oracle.method));
      }
      if target_bytes(rl.target) != oracle.target.as_bytes() {
        return Err(String::from("target mismatch"));
      }
      let mut h = FNV_OFFSET;
      let mut count = 0usize;
      for (k, v) in view.headers() {
        count += 1;
        h = hash_header_ordered(h, k.as_bytes(), v);
      }
      if count != oracle.headers.len() || h != oracle.ordered_hash {
        return Err(format!(
          "conn headers mismatch {count}/{} {h:#x}/{:#x}",
          oracle.headers.len(),
          oracle.ordered_hash
        ));
      }
      Ok(())
    }
    other => Err(format!("unexpected item: {other:?}")),
  }
}

fn check_slots_resp(oracle: &ResponseOracle, opts: ParseOptions) -> Result<(), String> {
  let mut slots: HeaderSlots<64> = HeaderSlots::new();
  let head = parse_response_head_into(&oracle.wire, &mut slots, opts)
    .map_err(|e| format!("parse_response_head_into err: {e:?}"))?
    .ok_or_else(|| String::from("parse_response_head_into returned None"))?;
  if head.consumed() != oracle.wire.len() {
    return Err(format!(
      "consumed {} != {}",
      head.consumed(),
      oracle.wire.len()
    ));
  }
  let sl = head.status_line();
  if sl.code != oracle.status {
    return Err(format!("status {} != {}", sl.code, oracle.status));
  }
  if sl.reason != oracle.reason.as_bytes() {
    return Err(String::from("reason mismatch"));
  }
  if version_minor(sl.version) != oracle.minor_version {
    return Err(String::from("version mismatch"));
  }
  if head.header_count() != oracle.headers.len() {
    return Err(format!(
      "headers {} != {}",
      head.header_count(),
      oracle.headers.len()
    ));
  }
  let mut h = FNV_OFFSET;
  for f in head.headers() {
    h = hash_header_ordered(h, f.name_bytes(), f.value());
  }
  if h != oracle.ordered_hash {
    return Err(format!("hash {h:#x} != {:#x}", oracle.ordered_hash));
  }
  Ok(())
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

fn check_conn_resp(oracle: &ResponseOracle) -> Result<(), String> {
  let mut conn = Connection::<Client, General>::new();
  let mut scratch = [0u8; 256];
  write_minimal_client_req(&mut conn, &mut scratch);
  let mut items = conn.handle(&oracle.wire);
  match items.next() {
    Ok(Some(Item::Head {
      view,
      line: StartLine::Status(sl),
      ..
    })) => {
      if sl.code != oracle.status || sl.reason != oracle.reason.as_bytes() {
        return Err(String::from("status line mismatch"));
      }
      let mut h = FNV_OFFSET;
      let mut count = 0usize;
      for (k, v) in view.headers() {
        count += 1;
        h = hash_header_ordered(h, k.as_bytes(), v);
      }
      if count != oracle.headers.len() || h != oracle.ordered_hash {
        return Err(String::from("response headers mismatch"));
      }
      Ok(())
    }
    other => Err(format!("unexpected item: {other:?}")),
  }
}

fn req_cases(
  workload_id: &'static str,
  workload_label: &'static str,
  oracle: RequestOracle,
) -> Vec<BenchCase> {
  let input_bytes = oracle.wire.len();
  let mut out = Vec::new();

  // HeaderSlots Relaxed (SWAR)
  {
    let o_check = oracle.clone();
    let o_run = oracle.clone();
    let mut slots: HeaderSlots<64> = HeaderSlots::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk_trusted",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto HeaderSlots Relaxed (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_relaxed",
        is_reference_floor: false,
        scope_note: "trusted-input framing (skips field validation)",
      },
      check: Box::new(move || check_slots_req(&o_check, ParseOptions::relaxed())),
      run: Box::new(move || {
        let head =
          parse_request_head_into(black_box(&o_run.wire), &mut slots, ParseOptions::relaxed())
            .expect("slots relaxed")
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

  // HeaderSlots Strict (SWAR)
  {
    let o_check = oracle.clone();
    let o_run = oracle.clone();
    let mut slots: HeaderSlots<64> = HeaderSlots::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto HeaderSlots Strict (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_strict",
        is_reference_floor: false,
        scope_note: "",
      },
      check: Box::new(move || check_slots_req(&o_check, ParseOptions::strict())),
      run: Box::new(move || {
        let head =
          parse_request_head_into(black_box(&o_run.wire), &mut slots, ParseOptions::strict())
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

  // Connection::handle head-only (SWAR)
  {
    let o_check = oracle.clone();
    let o_run = oracle.clone();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_only",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle head-only (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_conn_head",
        is_reference_floor: false,
        scope_note: "stateful FSM, head only",
      },
      check: Box::new(move || check_conn_req(&o_check)),
      run: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        let mut items = conn.handle(black_box(&o_run.wire));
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

  // Connection::handle + walk (SWAR)
  {
    let o_check = oracle.clone();
    let o_run = oracle;
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle + walk (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_conn_walk",
        is_reference_floor: false,
        scope_note: "stateful FSM + lazy walk",
      },
      check: Box::new(move || check_conn_req(&o_check)),
      run: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        let mut items = conn.handle(black_box(&o_run.wire));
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

  out
}

fn resp_cases(oracle: ResponseOracle) -> Vec<BenchCase> {
  let input_bytes = oracle.wire.len();
  let mut out = Vec::new();

  {
    let o_check = oracle.clone();
    let o_run = oracle.clone();
    let mut slots: HeaderSlots<64> = HeaderSlots::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk_trusted",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto HeaderSlots Relaxed (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_relaxed",
        is_reference_floor: false,
        scope_note: "trusted-input framing (skips field validation)",
      },
      check: Box::new(move || check_slots_resp(&o_check, ParseOptions::relaxed())),
      run: Box::new(move || {
        let head =
          parse_response_head_into(black_box(&o_run.wire), &mut slots, ParseOptions::relaxed())
            .expect("slots resp relaxed")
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

  {
    let o_check = oracle.clone();
    let o_run = oracle.clone();
    let mut slots: HeaderSlots<64> = HeaderSlots::new();
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto HeaderSlots Strict (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_strict",
        is_reference_floor: false,
        scope_note: "",
      },
      check: Box::new(move || check_slots_resp(&o_check, ParseOptions::strict())),
      run: Box::new(move || {
        let head =
          parse_response_head_into(black_box(&o_run.wire), &mut slots, ParseOptions::strict())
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

  {
    let o_check = oracle.clone();
    let o_run = oracle.clone();
    let mut scratch = [0u8; 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_exchange_head_only",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle head-only (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_conn_head",
        is_reference_floor: false,
        scope_note: "incl. open_request GET /",
      },
      check: Box::new(move || check_conn_resp(&o_check)),
      run: Box::new(move || {
        let mut conn = Connection::<Client, General>::new();
        write_minimal_client_req(&mut conn, &mut scratch);
        let mut items = conn.handle(black_box(&o_run.wire));
        match items.next() {
          Ok(Some(Item::Head {
            line: StartLine::Status(sl),
            ..
          })) => u64::from(sl.code) + sl.reason.len() as u64,
          other => panic!("conn resp head-only failed: {other:?}"),
        }
      }),
    });
  }

  {
    let o_check = oracle.clone();
    let o_run = oracle;
    let mut scratch = [0u8; 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_exchange",
        contender_id: "fulmar",
        input_bytes,
        implementation: "h1-proto Connection::handle + walk (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_conn_walk",
        is_reference_floor: false,
        scope_note: "incl. open_request GET / + lazy walk",
      },
      check: Box::new(move || check_conn_resp(&o_check)),
      run: Box::new(move || {
        let mut conn = Connection::<Client, General>::new();
        write_minimal_client_req(&mut conn, &mut scratch);
        let mut items = conn.handle(black_box(&o_run.wire));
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

  out
}

fn keep_alive_cases(get_browser: Vec<u8>) -> Vec<BenchCase> {
  let input_bytes = get_browser.len();
  let mut out = Vec::new();
  let empty_fields: &[(&str, &[u8])] = &[];

  // Reused keep-alive Connection (SWAR)
  {
    let wire_check = get_browser.clone();
    let wire_run = get_browser.clone();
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
        implementation: "Reused keep-alive Connection + handle + send_response(204) (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_keepalive",
        is_reference_floor: false,
        scope_note: "",
      },
      check: Box::new(move || {
        let mut c = Connection::<Server, General>::new();
        let mut out_buf = [0u8; 256];
        for _ in 0..3 {
          {
            let mut items = c.handle(&wire_check);
            while items
              .next()
              .map_err(|e| format!("keep-alive handle err: {e:?}"))?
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
            .map_err(|e| format!("keep-alive send_response err: {e:?}"))?;
          if &out_buf[..n] != b"HTTP/1.1 204 No Content\r\n\r\n" {
            return Err(String::from("unexpected 204 response bytes"));
          }
        }
        Ok(())
      }),
      run: Box::new(move || {
        {
          let mut items = conn.handle(black_box(&wire_run));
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

  // Fresh Connection per request (SWAR)
  {
    let wire_check = get_browser.clone();
    let wire_run = get_browser;
    let mut resp_buf = [0u8; 256];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1f_keep_alive",
        workload_label: "1f. Keep-Alive Reuse (get_browser + 204)",
        operation_group: "keep_alive_exchange",
        contender_id: "fulmar",
        input_bytes,
        implementation: "Fresh Connection + handle + send_response(204) (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_fresh",
        is_reference_floor: false,
        scope_note: "",
      },
      check: Box::new(move || {
        let mut c = Connection::<Server, General>::new();
        let mut out_buf = [0u8; 256];
        {
          let mut items = c.handle(&wire_check);
          while items
            .next()
            .map_err(|e| format!("fresh handle err: {e:?}"))?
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
          .map_err(|e| format!("fresh send_response err: {e:?}"))?;
        if &out_buf[..n] != b"HTTP/1.1 204 No Content\r\n\r\n" {
          return Err(String::from("unexpected 204 bytes"));
        }
        Ok(())
      }),
      run: Box::new(move || {
        let mut conn = Connection::<Server, General>::new();
        {
          let mut items = conn.handle(black_box(&wire_run));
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
  let full_check = fixture.full_request.clone();
  let full_run = fixture.full_request;
  let mut out = Vec::new();

  // parse_chunk + parse_chunk_trailers_into (SWAR)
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
        implementation: "h1-proto parse_chunk + parse_chunk_trailers_into (SWAR)",
        is_fulmar: true,
        fulmar_variant: "swar_stateless_chunked",
        is_reference_floor: false,
        scope_note: "raw body only, stateless + trailers",
      },
      check: Box::new(move || {
        let mut s: HeaderSlots<16> = HeaderSlots::new();
        let mut pos = 0usize;
        let mut decoded = 0usize;
        let mut hash = FNV_OFFSET;
        loop {
          match parse_chunk(&raw_static[pos..])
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
          match parse_chunk(&data[pos..]).expect("parse_chunk") {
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

  // parse_chunk_size (SWAR)
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite2",
      workload_id,
      workload_label,
      operation_group: "chunked_size_line",
      contender_id: "fulmar",
      input_bytes,
      implementation: "h1-proto parse_chunk_size (SWAR)",
      is_fulmar: true,
      fulmar_variant: "swar_chunk_size",
      is_reference_floor: false,
      scope_note: "raw body only, size-line",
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

  // Connection::handle head+chunked (SWAR)
  out.push(BenchCase {
    meta: CaseMeta {
      suite_id: "suite2",
      workload_id,
      workload_label,
      operation_group: "chunked_full_request",
      contender_id: "fulmar",
      input_bytes,
      implementation: "h1-proto Connection::handle head+chunked (SWAR)",
      is_fulmar: true,
      fulmar_variant: "swar",
      is_reference_floor: false,
      scope_note: "incl. POST head + full FSM",
    },
    check: Box::new(move || {
      let mut conn = Connection::<Server, General>::new();
      let mut items = conn.handle(&full_check);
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
          "chunked mismatch done={done} len={decoded}/{exp_len} hash={hash:#x}/{exp_hash:#x}"
        ));
      }
      Ok(())
    }),
    run: Box::new(move || {
      let mut conn = Connection::<Server, General>::new();
      let mut items = conn.handle(black_box(&full_run));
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

  out
}

fn encode_req_case(
  workload_id: &'static str,
  workload_label: &'static str,
  oracle: RequestOracle,
) -> BenchCase {
  let input_bytes = oracle.wire.len();
  let owned_headers: &'static [(String, Vec<u8>)] = Box::leak(oracle.headers.into_boxed_slice());
  let field_pairs: &'static [(&'static str, &'static [u8])] = Box::leak(
    owned_headers
      .iter()
      .map(|(k, v)| (k.as_str(), v.as_slice()))
      .collect::<Vec<_>>()
      .into_boxed_slice(),
  );
  let method: &'static str = Box::leak(oracle.method.into_boxed_str());
  let target: &'static str = Box::leak(oracle.target.into_boxed_str());
  let expected_wire = oracle.wire;
  let mut out_buf = vec![0u8; expected_wire.len() + 1024];

  BenchCase {
    meta: CaseMeta {
      suite_id: "suite3",
      workload_id,
      workload_label,
      operation_group: "head_encode",
      contender_id: "fulmar",
      input_bytes,
      implementation: "h1-proto open_request (SWAR)",
      is_fulmar: true,
      fulmar_variant: "swar",
      is_reference_floor: false,
      scope_note: "",
    },
    check: Box::new(move || {
      let mut buf = vec![0u8; expected_wire.len() + 1024];
      let mut conn = Connection::<Client, General>::new();
      let n = conn
        .open_request(
          method,
          &Target::Origin {
            path_and_query: target,
          },
          field_pairs,
          BodyPlan::None,
          &mut buf,
        )
        .map_err(|e| format!("open_request err: {e:?}"))?;
      if &buf[..n] != expected_wire.as_slice() {
        return Err(format!(
          "encoded req bytes differ (len {n} vs {})",
          expected_wire.len()
        ));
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
          field_pairs,
          BodyPlan::None,
          &mut out_buf,
        )
        .expect("open_request");
      black_box(&out_buf[..n]).len() as u64
    }),
  }
}

fn encode_resp_case(oracle: ResponseOracle) -> BenchCase {
  let input_bytes = oracle.wire.len();
  let owned_headers: &'static [(String, Vec<u8>)] = Box::leak(oracle.headers.into_boxed_slice());
  let field_pairs: &'static [(&'static str, &'static [u8])] = Box::leak(
    owned_headers
      .iter()
      .map(|(k, v)| (k.as_str(), v.as_slice()))
      .collect::<Vec<_>>()
      .into_boxed_slice(),
  );
  let code = oracle.status;
  let reason: &'static [u8] = Box::leak(oracle.reason.into_bytes().into_boxed_slice());
  let length = oracle.content_length;
  let expected_wire = oracle.wire;
  let mut out_buf = vec![0u8; expected_wire.len() + 1024];

  BenchCase {
    meta: CaseMeta {
      suite_id: "suite3",
      workload_id: "3c_encode_response",
      workload_label: "3c. Head Encode response (471 B, 12h)",
      operation_group: "head_encode_exchange",
      contender_id: "fulmar",
      input_bytes,
      implementation: "h1-proto send_response (SWAR)",
      is_fulmar: true,
      fulmar_variant: "swar",
      is_reference_floor: false,
      scope_note: "incl. inbound minimal GET /",
    },
    check: Box::new(move || {
      let mut buf = vec![0u8; expected_wire.len() + 1024];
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
          reason,
          field_pairs,
          BodyPlan::ContentLength(length),
          &mut buf,
        )
        .map_err(|e| format!("send_response err: {e:?}"))?;
      if &buf[..n] != expected_wire.as_slice() {
        return Err(format!(
          "encoded resp bytes differ (len {n} vs {})",
          expected_wire.len()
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
          reason,
          field_pairs,
          BodyPlan::ContentLength(length),
          &mut out_buf,
        )
        .expect("send_response");
      black_box(&out_buf[..n]).len() as u64
    }),
  }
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
  cases.push(encode_req_case(
    "3a_encode_get_browser",
    "3a. Head Encode get_browser (658 B, 14h)",
    get_browser,
  ));
  cases.push(encode_req_case(
    "3b_encode_request_fields",
    "3b. Head Encode request_fields (4,096 B, 40h)",
    req_fields,
  ));
  cases.push(encode_resp_case(response));
  cases
}
