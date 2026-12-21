//! Isolated `httparse` (`default-features = false`, true scalar/SWAR without SIMD)
//! benchmark suite covering Suites 1a..1e and 2a..2b.

use std::collections::BTreeMap;
use std::hint::black_box;

use bench_common::fixtures::{
  CLASSIC_HTTPARSE, ChunkedFixture, FNV_OFFSET, GET_BROWSER_SRC, MINIMAL_API_GET,
  REQUEST_FIELDS_SRC, RESPONSE_SRC, RequestOracle, ResponseOracle, fnv1a_bytes,
  hash_header_ordered, normalize_crlf_head,
};
use bench_common::{BenchCase, BuildProvenance, CaseMeta};

pub fn build_provenance() -> BuildProvenance {
  bench_common::crate_build_provenance!(
    "none",
    bench_common::probe_httparse_backend!(httparse::Error)
  )
}

pub fn crate_versions() -> BTreeMap<&'static str, &'static str> {
  let mut m = BTreeMap::new();
  m.insert("httparse-scalar", "1.10.1 (no_std)");
  m
}

fn req_cases(
  workload_id: &'static str,
  workload_label: &'static str,
  oracle: RequestOracle,
) -> Vec<BenchCase> {
  let input_bytes = oracle.wire.len();
  let wire_static: &'static [u8] = Box::leak(oracle.wire.clone().into_boxed_slice());
  let mut out = Vec::new();

  // parse only
  {
    let o_check = oracle.clone();
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_only",
        contender_id: "httparse",
        input_bytes,
        implementation: "httparse scalar/SWAR (parse only, no_std)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "parse only",
      },
      check: Box::new(move || check_httparse_req(&o_check)),
      run: Box::new(move || {
        let mut req = httparse::Request::new(&mut headers_buf);
        match req.parse(black_box(wire_static)) {
          Ok(httparse::Status::Complete(n)) => n as u64 ^ req.headers.len() as u64,
          other => panic!("httparse scalar req parse failed: {other:?}"),
        }
      }),
    });
  }

  // parse + walk
  {
    let o_check = oracle;
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id,
        workload_label,
        operation_group: "head_parse_walk",
        contender_id: "httparse",
        input_bytes,
        implementation: "httparse scalar/SWAR (parse + walk, no_std)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "",
      },
      check: Box::new(move || check_httparse_req(&o_check)),
      run: Box::new(move || {
        let mut req = httparse::Request::new(&mut headers_buf);
        match req.parse(black_box(wire_static)) {
          Ok(httparse::Status::Complete(n)) => {
            let mut acc = n as u64
              + req.method.map_or(0, str::len) as u64
              + req.path.map_or(0, str::len) as u64;
            for h in req.headers.iter() {
              acc = acc.wrapping_add(h.name.len() as u64 + h.value.len() as u64);
            }
            acc
          }
          other => panic!("httparse scalar req parse failed: {other:?}"),
        }
      }),
    });
  }

  out
}

fn check_httparse_req(oracle: &RequestOracle) -> Result<(), String> {
  let mut headers = [httparse::EMPTY_HEADER; 64];
  let mut req = httparse::Request::new(&mut headers);
  let consumed = match req.parse(&oracle.wire) {
    Ok(httparse::Status::Complete(n)) => n,
    other => return Err(format!("expected Complete, got {other:?}")),
  };
  if consumed != oracle.wire.len() {
    return Err(format!(
      "consumed {consumed} != expected {}",
      oracle.wire.len()
    ));
  }
  if req.method != Some(oracle.method.as_str()) {
    return Err(format!("method {:?} != {}", req.method, oracle.method));
  }
  if req.path != Some(oracle.target.as_str()) {
    return Err(format!("path {:?} != {}", req.path, oracle.target));
  }
  if req.version != Some(oracle.minor_version) {
    return Err(format!(
      "version {:?} != {}",
      req.version, oracle.minor_version
    ));
  }
  if req.headers.len() != oracle.headers.len() {
    return Err(format!(
      "headers {} != {}",
      req.headers.len(),
      oracle.headers.len()
    ));
  }
  let mut h = FNV_OFFSET;
  for hdr in req.headers.iter() {
    h = hash_header_ordered(h, hdr.name.as_bytes(), hdr.value);
  }
  if h != oracle.ordered_hash {
    return Err(format!(
      "header hash {h:#x} != expected {:#x}",
      oracle.ordered_hash
    ));
  }
  Ok(())
}

fn resp_cases(oracle: ResponseOracle) -> Vec<BenchCase> {
  let input_bytes = oracle.wire.len();
  let wire_static: &'static [u8] = Box::leak(oracle.wire.clone().into_boxed_slice());
  let mut out = Vec::new();

  {
    let o_check = oracle.clone();
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_only",
        contender_id: "httparse",
        input_bytes,
        implementation: "httparse scalar/SWAR (parse only, no_std)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "parse only",
      },
      check: Box::new(move || check_httparse_resp(&o_check)),
      run: Box::new(move || {
        let mut resp = httparse::Response::new(&mut headers_buf);
        match resp.parse(black_box(wire_static)) {
          Ok(httparse::Status::Complete(n)) => n as u64 ^ resp.headers.len() as u64,
          other => panic!("httparse scalar resp parse failed: {other:?}"),
        }
      }),
    });
  }

  {
    let o_check = oracle;
    let mut headers_buf = [httparse::EMPTY_HEADER; 64];
    out.push(BenchCase {
      meta: CaseMeta {
        suite_id: "suite1",
        workload_id: "1c_response",
        workload_label: "1c. response (471 B, 12h)",
        operation_group: "head_parse_walk",
        contender_id: "httparse",
        input_bytes,
        implementation: "httparse scalar/SWAR (parse + walk, no_std)",
        is_fulmar: false,
        fulmar_variant: "",
        is_reference_floor: false,
        scope_note: "",
      },
      check: Box::new(move || check_httparse_resp(&o_check)),
      run: Box::new(move || {
        let mut resp = httparse::Response::new(&mut headers_buf);
        match resp.parse(black_box(wire_static)) {
          Ok(httparse::Status::Complete(n)) => {
            let mut acc =
              n as u64 + u64::from(resp.code.unwrap_or(0)) + resp.reason.map_or(0, str::len) as u64;
            for h in resp.headers.iter() {
              acc = acc.wrapping_add(h.name.len() as u64 + h.value.len() as u64);
            }
            acc
          }
          other => panic!("httparse scalar resp parse failed: {other:?}"),
        }
      }),
    });
  }

  out
}

fn check_httparse_resp(oracle: &ResponseOracle) -> Result<(), String> {
  let mut headers = [httparse::EMPTY_HEADER; 64];
  let mut resp = httparse::Response::new(&mut headers);
  let consumed = match resp.parse(&oracle.wire) {
    Ok(httparse::Status::Complete(n)) => n,
    other => return Err(format!("expected Complete, got {other:?}")),
  };
  if consumed != oracle.wire.len() {
    return Err(format!(
      "consumed {consumed} != expected {}",
      oracle.wire.len()
    ));
  }
  if resp.code != Some(oracle.status) {
    return Err(format!("code {:?} != {}", resp.code, oracle.status));
  }
  if resp.reason != Some(oracle.reason.as_str()) {
    return Err(format!("reason {:?} != {}", resp.reason, oracle.reason));
  }
  if resp.version != Some(oracle.minor_version) {
    return Err(format!(
      "version {:?} != {}",
      resp.version, oracle.minor_version
    ));
  }
  if resp.headers.len() != oracle.headers.len() {
    return Err(format!(
      "headers {} != {}",
      resp.headers.len(),
      oracle.headers.len()
    ));
  }
  let mut h = FNV_OFFSET;
  for hdr in resp.headers.iter() {
    h = hash_header_ordered(h, hdr.name.as_bytes(), hdr.value);
  }
  if h != oracle.ordered_hash {
    return Err(format!(
      "header hash {h:#x} != expected {:#x}",
      oracle.ordered_hash
    ));
  }
  Ok(())
}

fn chunked_case(
  workload_id: &'static str,
  workload_label: &'static str,
  chunk_size: usize,
  chunk_count: usize,
) -> BenchCase {
  let fixture = ChunkedFixture::build(chunk_size, chunk_count);
  let input_bytes = fixture.expected_payload.len();
  let raw_check = fixture.raw_body.clone();
  let exp_len = fixture.expected_payload.len();
  let exp_hash = fixture.payload_hash;
  let raw_run = fixture.raw_body;

  BenchCase {
    meta: CaseMeta {
      suite_id: "suite2",
      workload_id,
      workload_label,
      operation_group: "chunked_size_line",
      contender_id: "httparse",
      input_bytes,
      implementation: "httparse::parse_chunk_size scalar/SWAR (no_std)",
      is_fulmar: false,
      fulmar_variant: "",
      is_reference_floor: false,
      scope_note: "raw body only",
    },
    check: Box::new(move || {
      let mut pos = 0usize;
      let mut decoded = 0usize;
      let mut hash = FNV_OFFSET;
      loop {
        match httparse::parse_chunk_size(&raw_check[pos..]) {
          Ok(httparse::Status::Complete((next, size))) => {
            pos += next;
            let sz = size as usize;
            if sz == 0 {
              if raw_check.get(pos..pos + 2) != Some(b"\r\n") {
                return Err(String::from("missing final CRLF"));
              }
              pos += 2;
              break;
            }
            let chunk = raw_check
              .get(pos..pos + sz)
              .ok_or_else(|| String::from("truncated chunk"))?;
            hash = fnv1a_bytes(hash, chunk);
            decoded += sz;
            pos += sz;
            if raw_check.get(pos..pos + 2) != Some(b"\r\n") {
              return Err(String::from("missing chunk CRLF"));
            }
            pos += 2;
          }
          other => return Err(format!("parse_chunk_size failed: {other:?}")),
        }
      }
      if pos != raw_check.len() || decoded != exp_len || hash != exp_hash {
        return Err(format!(
          "mismatch pos={pos}/{} len={decoded}/{exp_len} hash={hash:#x}/{exp_hash:#x}",
          raw_check.len()
        ));
      }
      Ok(())
    }),
    run: Box::new(move || {
      let data = black_box(raw_run.as_slice());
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
          other => panic!("httparse scalar chunked failed: {other:?}"),
        }
      }
      total ^ pos as u64
    }),
  }
}

pub fn build_cases() -> Vec<BenchCase> {
  let mut cases = Vec::new();
  cases.extend(req_cases(
    "1a_get_browser",
    "1a. get_browser (658 B, 14h)",
    RequestOracle::from_wire(normalize_crlf_head(GET_BROWSER_SRC)),
  ));
  cases.extend(req_cases(
    "1b_request_fields",
    "1b. request_fields (4,096 B, 40h)",
    RequestOracle::from_wire(normalize_crlf_head(REQUEST_FIELDS_SRC)),
  ));
  cases.extend(resp_cases(ResponseOracle::from_wire(normalize_crlf_head(
    RESPONSE_SRC,
  ))));
  cases.extend(req_cases(
    "1d_classic_httparse",
    "1d. Classic httparse (720 B, 9h)",
    RequestOracle::from_wire(CLASSIC_HTTPARSE.to_vec()),
  ));
  cases.extend(req_cases(
    "1e_minimal_api_get",
    "1e. Minimal API GET (110 B, 4h)",
    RequestOracle::from_wire(MINIMAL_API_GET.to_vec()),
  ));
  cases.push(chunked_case(
    "2a_chunked_4k",
    "2a. Chunked 4 KiB (64x64 B)",
    64,
    64,
  ));
  cases.push(chunked_case(
    "2b_chunked_64k",
    "2b. Chunked 64 KiB (16x4 KiB)",
    4096,
    16,
  ));
  cases
}
