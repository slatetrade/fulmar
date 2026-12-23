//! Shared fixtures, reference oracles, and FNV-1a checksums for all 5 suites.

pub const GET_BROWSER_SRC: &str = include_str!("../../../perf/fixtures/h1/get_browser.http");
pub const REQUEST_FIELDS_SRC: &str = include_str!("../../../perf/fixtures/h1/request_fields.http");
pub const RESPONSE_SRC: &str = include_str!("../../../perf/fixtures/h1/response.http");
pub const BINARY_BLOCK: &[u8] = include_bytes!("../../../perf/fixtures/binary.bin");
const _: () = assert!(!BINARY_BLOCK.is_empty());

pub const CONTENT_TYPE_SRC: &str =
  include_str!("../../../perf/fixtures/semantics/content_type.txt");
pub const ACCEPT_SRC: &str = include_str!("../../../perf/fixtures/semantics/accept.txt");
pub const LONG_VALUE_SRC: &[u8] = include_bytes!("../../../perf/fixtures/semantics/long_value.txt");

pub const QPACK_REQUEST_SRC: &str = include_str!("../../../perf/fixtures/qpack/request.txt");
pub const QPACK_RESPONSE_SRC: &str = include_str!("../../../perf/fixtures/qpack/response.txt");

/// Minimal request read/written before a stateful `h1-proto` response exchange.
pub const MINIMAL_REQUEST: &[u8] = b"GET / HTTP/1.1\r\nHost: www.example.com\r\n\r\n";

/// Classic 720-byte, 9-header `httparse` benchmark request.
pub const CLASSIC_HTTPARSE: &[u8] = b"\
GET /wp-content/uploads/2010/03/hello-kitty-darth-vader-pink.jpg HTTP/1.1\r\n\
Host: www.kittyhell.com\r\n\
User-Agent: Mozilla/5.0 (Macintosh; U; Intel Mac OS X 10.6; ja-JP-mac; rv:1.9.2.3) Gecko/20100401 Firefox/3.6.3 Pathtraq/0.9\r\n\
Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
Accept-Language: ja,en-us;q=0.7,en;q=0.3\r\n\
Accept-Encoding: gzip,deflate\r\n\
Accept-Charset: Shift_JIS,utf-8;q=0.7,*;q=0.7\r\n\
Keep-Alive: 115\r\n\
Connection: keep-alive\r\n\
Cookie: wp_ozh_wsa_visits=2; wp_ozh_wsa_visit_lasttime=xxxxxxxxxx; __utma=xxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.xxxxxxxxxx.x; __utmz=xxxxxxxxx.xxxxxxxxxx.x.x.utmccn=(referral)|utmcsr=reader.livedoor.com|utmcct=/reader/|utmcmd=referral|padding=under256\r\n\r\n";

/// Minimal 110-byte, 4-header API GET request.
pub const MINIMAL_API_GET: &[u8] = b"\
GET /v1/health HTTP/1.1\r\n\
Host: api.example.com\r\n\
Accept: application/json\r\n\
Connection: keep-alive\r\n\
X-Id: 42\r\n\r\n";

/// Chrome-style multipart boundary matching `perf/benches/workloads/semantics.rs`.
pub const MULTIPART_BOUNDARY: &[u8] = b"----WebKitFormBoundaryq2HkVQ8iB3dM4fXr";

/// Eight valid HTTP-date inputs (IMF-fixdate, RFC 850, asctime) paired with
/// their canonical IMF-fixdate outputs.
pub const HTTP_DATES: &[(&str, &str)] = &[
  (
    "Sun, 06 Nov 1994 08:49:37 GMT",
    "Sun, 06 Nov 1994 08:49:37 GMT",
  ),
  (
    "Sunday, 06-Nov-94 08:49:37 GMT",
    "Sun, 06 Nov 1994 08:49:37 GMT",
  ),
  ("Sun Nov  6 08:49:37 1994", "Sun, 06 Nov 1994 08:49:37 GMT"),
  (
    "Thu, 01 Jan 1970 00:00:00 GMT",
    "Thu, 01 Jan 1970 00:00:00 GMT",
  ),
  (
    "Sun, 02 Oct 2016 14:44:11 GMT",
    "Sun, 02 Oct 2016 14:44:11 GMT",
  ),
  (
    "Fri, 15 May 2015 15:34:21 GMT",
    "Fri, 15 May 2015 15:34:21 GMT",
  ),
  (
    "Tuesday, 09-Dec-25 21:03:11 GMT",
    "Tue, 09 Dec 2025 21:03:11 GMT",
  ),
  (
    "Thu, 29 Feb 2024 12:34:56 GMT",
    "Thu, 29 Feb 2024 12:34:56 GMT",
  ),
];

pub const FNV_OFFSET: u64 = 0xcbf2_9ce4_8422_2325;
pub const FNV_PRIME: u64 = 0x0100_0000_01b3;

#[inline]
pub fn fnv1a_byte(mut h: u64, b: u8) -> u64 {
  h ^= u64::from(b);
  h.wrapping_mul(FNV_PRIME)
}

#[inline]
pub fn fnv1a_bytes(mut h: u64, bytes: &[u8]) -> u64 {
  for &b in bytes {
    h ^= u64::from(b);
    h = h.wrapping_mul(FNV_PRIME);
  }
  h
}

#[inline]
pub fn fnv1a_ascii_lower(mut h: u64, bytes: &[u8]) -> u64 {
  for &b in bytes {
    h ^= u64::from(b.to_ascii_lowercase());
    h = h.wrapping_mul(FNV_PRIME);
  }
  h
}

#[inline]
pub fn fnv1a_slice(bytes: &[u8]) -> u64 {
  fnv1a_bytes(FNV_OFFSET, bytes)
}

#[inline]
pub fn hash_header_ordered(mut h: u64, name: &[u8], value: &[u8]) -> u64 {
  h = fnv1a_ascii_lower(h, name);
  h = fnv1a_byte(h, 0x00);
  h = fnv1a_bytes(h, value);
  fnv1a_byte(h, 0xFF)
}

#[inline]
pub fn hash_header_pair(name: &[u8], value: &[u8]) -> u64 {
  hash_header_ordered(FNV_OFFSET, name, value)
}

/// Converts an LF-delimited fixture file into a CRLF wire head ending with `\r\n\r\n`.
pub fn normalize_crlf_head(src: &str) -> Vec<u8> {
  let mut out = Vec::with_capacity(src.len() + 64);
  for line in src.lines() {
    let trimmed = line.trim_end_matches('\r');
    if trimmed.is_empty() {
      break;
    }
    out.extend_from_slice(trimmed.as_bytes());
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"\r\n");
  out
}

/// Tiles `block` to exact length `len`.
pub fn tile_bytes(block: &[u8], len: usize) -> Vec<u8> {
  assert!(
    !block.is_empty() || len == 0,
    "tile_bytes requires a non-empty block when len > 0"
  );
  let mut out = Vec::with_capacity(len);
  while out.len() < len {
    let take = (len - out.len()).min(block.len());
    out.extend_from_slice(&block[..take]);
  }
  out
}

/// Non-empty lines of a static `include_str!` fixture.
pub fn fixture_lines(src: &'static str) -> Vec<&'static str> {
  src
    .lines()
    .map(|l| l.trim_end_matches('\r'))
    .filter(|l| !l.is_empty())
    .collect()
}

/// Reference oracle for an HTTP/1.1 request head.
#[derive(Clone, Debug)]
pub struct RequestOracle {
  pub wire: Vec<u8>,
  pub method: String,
  pub target: String,
  pub minor_version: u8,
  pub headers: Vec<(String, Vec<u8>)>,
  pub ordered_hash: u64,
  pub bag_xor: u64,
  pub bag_sum: u64,
}

impl RequestOracle {
  pub fn from_wire(wire: Vec<u8>) -> Self {
    let mut lines = wire
      .split(|&b| b == b'\n')
      .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let start = lines.next().expect("request start line");
    let mut parts = start.split(|&b| b == b' ');
    let method = std::str::from_utf8(parts.next().expect("method"))
      .expect("utf8 method")
      .to_string();
    let target = std::str::from_utf8(parts.next().expect("target"))
      .expect("utf8 target")
      .to_string();
    let version = parts.next().expect("version");
    let minor_version = match version {
      b"HTTP/1.1" => 1,
      b"HTTP/1.0" => 0,
      _ => panic!("unexpected HTTP version in fixture"),
    };

    let mut headers = Vec::new();
    let mut ordered_hash = FNV_OFFSET;
    let mut bag_xor = 0u64;
    let mut bag_sum = 0u64;
    for line in lines {
      if line.is_empty() {
        break;
      }
      assert!(
        !matches!(line.first(), Some(b' ' | b'\t')),
        "obs-fold continuation line not permitted in request fixture oracle"
      );
      let colon = line
        .iter()
        .position(|&b| b == b':')
        .expect("header colon in fixture");
      let name = std::str::from_utf8(&line[..colon])
        .expect("utf8 header name")
        .to_string();
      let mut val = &line[colon + 1..];
      while let Some((&b, rest)) = val.split_first() {
        if b == b' ' || b == b'\t' {
          val = rest;
        } else {
          break;
        }
      }
      while let Some((&b, rest)) = val.split_last() {
        if b == b' ' || b == b'\t' {
          val = rest;
        } else {
          break;
        }
      }
      ordered_hash = hash_header_ordered(ordered_hash, name.as_bytes(), val);
      let pair_h = hash_header_pair(name.as_bytes(), val);
      bag_xor ^= pair_h;
      bag_sum = bag_sum.wrapping_add(pair_h);
      headers.push((name, val.to_vec()));
    }

    Self {
      wire,
      method,
      target,
      minor_version,
      headers,
      ordered_hash,
      bag_xor,
      bag_sum,
    }
  }
}

/// Reference oracle for an HTTP/1.1 response head.
#[derive(Clone, Debug)]
pub struct ResponseOracle {
  pub wire: Vec<u8>,
  pub status: u16,
  pub reason: String,
  pub minor_version: u8,
  pub content_length: u64,
  pub headers: Vec<(String, Vec<u8>)>,
  pub ordered_hash: u64,
}

impl ResponseOracle {
  pub fn from_wire(wire: Vec<u8>) -> Self {
    let mut lines = wire
      .split(|&b| b == b'\n')
      .map(|l| l.strip_suffix(b"\r").unwrap_or(l));
    let start = lines.next().expect("response start line");
    let minor_version = match &start[..8] {
      b"HTTP/1.1" => 1,
      b"HTTP/1.0" => 0,
      _ => panic!("unexpected HTTP version in response fixture"),
    };
    let status: u16 = std::str::from_utf8(&start[9..12])
      .expect("status digits")
      .parse()
      .expect("u16 status");
    let reason = std::str::from_utf8(&start[13..])
      .expect("utf8 reason")
      .to_string();

    let mut headers = Vec::new();
    let mut ordered_hash = FNV_OFFSET;
    let mut content_length = 0u64;
    for line in lines {
      if line.is_empty() {
        break;
      }
      assert!(
        !matches!(line.first(), Some(b' ' | b'\t')),
        "obs-fold continuation line not permitted in response fixture oracle"
      );
      let colon = line
        .iter()
        .position(|&b| b == b':')
        .expect("header colon in response fixture");
      let name = std::str::from_utf8(&line[..colon])
        .expect("utf8 header name")
        .to_string();
      let mut val = &line[colon + 1..];
      while let Some((&b, rest)) = val.split_first() {
        if b == b' ' || b == b'\t' {
          val = rest;
        } else {
          break;
        }
      }
      while let Some((&b, rest)) = val.split_last() {
        if b == b' ' || b == b'\t' {
          val = rest;
        } else {
          break;
        }
      }
      if name.eq_ignore_ascii_case("content-length") {
        content_length = std::str::from_utf8(val)
          .expect("utf8 cl")
          .parse()
          .expect("u64 cl");
      }
      ordered_hash = hash_header_ordered(ordered_hash, name.as_bytes(), val);
      headers.push((name, val.to_vec()));
    }

    Self {
      wire,
      status,
      reason,
      minor_version,
      content_length,
      headers,
      ordered_hash,
    }
  }
}

/// Chunked transfer-encoding fixture holding both raw chunked body and full
/// `POST /upload` request bytes.
pub struct ChunkedFixture {
  pub raw_body: Vec<u8>,
  pub full_request: Vec<u8>,
  pub expected_payload: Vec<u8>,
  pub payload_hash: u64,
}

impl ChunkedFixture {
  pub fn build(chunk_size: usize, chunk_count: usize) -> Self {
    let total = chunk_size * chunk_count;
    let expected_payload = tile_bytes(BINARY_BLOCK, total);
    let payload_hash = fnv1a_slice(&expected_payload);

    let mut raw_body = Vec::with_capacity(total + chunk_count * 12 + 8);
    let size_hex = format!("{chunk_size:x}\r\n");
    for idx in 0..chunk_count {
      let start = idx * chunk_size;
      raw_body.extend_from_slice(size_hex.as_bytes());
      raw_body.extend_from_slice(&expected_payload[start..start + chunk_size]);
      raw_body.extend_from_slice(b"\r\n");
    }
    raw_body.extend_from_slice(b"0\r\n\r\n");

    let head =
      b"POST /upload HTTP/1.1\r\nHost: api.example.com\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut full_request = Vec::with_capacity(head.len() + raw_body.len());
    full_request.extend_from_slice(head);
    full_request.extend_from_slice(&raw_body);

    Self {
      raw_body,
      full_request,
      expected_payload,
      payload_hash,
    }
  }
}

/// Multipart binary body fixture matching `perf/benches/workloads/semantics.rs`.
pub struct MultipartFixture {
  pub body: Vec<u8>,
  pub expected_len: usize,
  pub payload_hash: u64,
}

impl MultipartFixture {
  pub fn build(payload_len: usize) -> Self {
    let payload = tile_bytes(BINARY_BLOCK, payload_len);
    let payload_hash = fnv1a_slice(&payload);
    let mut body = Vec::with_capacity(payload_len + 256);
    body.extend_from_slice(b"--");
    body.extend_from_slice(MULTIPART_BOUNDARY);
    body.extend_from_slice(
      b"\r\nContent-Disposition: form-data; name=\"upload\"; filename=\"capture.bin\"\r\n\
        Content-Type: application/octet-stream\r\n\r\n",
    );
    body.extend_from_slice(&payload);
    body.extend_from_slice(b"\r\n--");
    body.extend_from_slice(MULTIPART_BOUNDARY);
    body.extend_from_slice(b"--\r\n");
    Self {
      body,
      expected_len: payload_len,
      payload_hash,
    }
  }
}

/// QPACK static-table section fixture built from `perf/fixtures/qpack/*.txt`.
pub struct QpackFixture {
  pub wire: Vec<u8>,
  pub expected: Vec<(&'static str, &'static str)>,
}

impl QpackFixture {
  pub fn build(src: &'static str) -> Self {
    let mut wire = vec![0x00, 0x00];
    let mut expected = Vec::new();
    for line in fixture_lines(src) {
      let mut cols = line.split('\t');
      let hex = cols.next().unwrap_or_default();
      let name = cols.next().expect("qpack fixture field name");
      let value = cols.next().unwrap_or_default();
      assert!(hex.len().is_multiple_of(2), "even hex length");
      for at in (0..hex.len()).step_by(2) {
        let byte = u8::from_str_radix(&hex[at..at + 2], 16).expect("valid hex");
        wire.push(byte);
      }
      expected.push((name, value));
    }
    Self { wire, expected }
  }
}
