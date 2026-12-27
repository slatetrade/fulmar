//! Shared fixtures, changing-block corpus, and checksum oracles for Suite 6
//! (HTTP/2) and Suite 7 (HTTP/3) benchmarks.
//!
//! All header field lists are derived directly from `perf/fixtures/qpack/request.txt`
//! (18 lines) and `perf/fixtures/qpack/response.txt` (12 lines) so HPACK and QPACK
//! results stand side by side on identical fields.

use crate::fixtures::{
  BINARY_BLOCK, FNV_OFFSET, LONG_VALUE_SRC, QPACK_REQUEST_SRC, QPACK_RESPONSE_SRC, QpackFixture,
  fnv1a_slice, hash_header_ordered, tile_bytes,
};

/// Number of changing header blocks in the 6c / 6d / 7c dynamic-table churn corpus.
pub const CHANGING_BLOCKS: usize = 256;

/// Body size (in octets) for single-exchange and 100-concurrent benchmarks (6g, 6h, 7e).
pub const EXCHANGE_BODY_LEN: usize = 400;

/// Body size (in octets) for HTTP/2 bulk upload/download benchmarks (6i): 1 MiB.
pub const BULK_BODY_LEN: usize = 1024 * 1024;

/// Frame payload size (in octets) for 6i (16 KiB).
pub const H2_DATA_FRAME_LEN: usize = 16_384;

/// QUIC STREAM chunk size (in octets) for 7d (1,200 octets).
pub const H3_STREAM_CHUNK_LEN: usize = 1_200;

/// Huffman benchmark value size (in octets) for 6e (1 KiB).
pub const HUFFMAN_VALUE_LEN: usize = 1_024;

/// Ordered field-list oracle with exact count and FNV-1a checksum over
/// lowercased names and raw values.
#[derive(Clone, Debug)]
pub struct FieldListOracle {
  pub fields: Vec<(String, String)>,
  pub count: usize,
  pub ordered_hash: u64,
  pub raw_bytes: usize,
}

impl FieldListOracle {
  pub fn from_pairs(pairs: Vec<(String, String)>) -> Self {
    let mut h = FNV_OFFSET;
    let mut raw_bytes = 0usize;
    for (name, value) in &pairs {
      h = hash_header_ordered(h, name.as_bytes(), value.as_bytes());
      raw_bytes += name.len() + value.len();
    }
    let count = pairs.len();
    Self {
      fields: pairs,
      count,
      ordered_hash: h,
      raw_bytes,
    }
  }

  /// Borrowed slice of `(&str, &str)` pairs for zero-copy callers.
  pub fn as_str_pairs(&self) -> Vec<(&str, &str)> {
    self
      .fields
      .iter()
      .map(|(n, v)| (n.as_str(), v.as_str()))
      .collect()
  }

  /// Borrowed slice of `(&[u8], &[u8])` pairs for byte-oriented callers.
  pub fn as_byte_pairs(&self) -> Vec<(&[u8], &[u8])> {
    self
      .fields
      .iter()
      .map(|(n, v)| (n.as_bytes(), v.as_bytes()))
      .collect()
  }
}

/// Checks exact field count, order, and FNV-1a checksum over `(name, value)` bytes.
pub fn verify_fields<'a>(
  oracle: &FieldListOracle,
  iter: impl IntoIterator<Item = (&'a [u8], &'a [u8])>,
) -> Result<(), String> {
  let mut count = 0usize;
  let mut h = FNV_OFFSET;
  for (name, value) in iter {
    if let Some((exp_n, exp_v)) = oracle.fields.get(count)
      && (!name.eq_ignore_ascii_case(exp_n.as_bytes()) || value != exp_v.as_bytes())
    {
      return Err(format!(
        "field[{count}] mismatch: ({:?}, {:?}) != ({:?}, {:?})",
        String::from_utf8_lossy(name),
        String::from_utf8_lossy(value),
        exp_n,
        exp_v
      ));
    }
    h = hash_header_ordered(h, name, value);
    count += 1;
  }
  if count != oracle.count {
    return Err(format!("field count {count} != {}", oracle.count));
  }
  if h != oracle.ordered_hash {
    return Err(format!(
      "field hash {h:#018x} != {:#018x}",
      oracle.ordered_hash
    ));
  }
  Ok(())
}

/// The 18 request fields from `perf/fixtures/qpack/request.txt`.
pub fn request_oracle() -> FieldListOracle {
  let f = QpackFixture::build(QPACK_REQUEST_SRC);
  FieldListOracle::from_pairs(
    f.expected
      .into_iter()
      .map(|(n, v)| (String::from(n), String::from(v)))
      .collect(),
  )
}

/// The 18 request fields adapted to `POST` with an explicit `content-length`
/// (for 6i 1 MiB upload).
pub fn post_request_oracle(content_length: &str) -> FieldListOracle {
  let mut fields = request_oracle().fields;
  for (n, v) in &mut fields {
    if n == ":method" {
      *v = String::from("POST");
    }
  }
  fields.push((String::from("content-length"), String::from(content_length)));
  FieldListOracle::from_pairs(fields)
}

/// The 12 response fields from `perf/fixtures/qpack/response.txt`.
pub fn response_oracle() -> FieldListOracle {
  let f = QpackFixture::build(QPACK_RESPONSE_SRC);
  FieldListOracle::from_pairs(
    f.expected
      .into_iter()
      .map(|(n, v)| (String::from(n), String::from(v)))
      .collect(),
  )
}

/// The 12 response fields with `content-length` adjusted to match the actual
/// response body length (e.g. `"400"`, `"0"`, or `"1048576"`).
pub fn response_oracle_with_len(content_length: &str) -> FieldListOracle {
  let mut fields = response_oracle().fields;
  for (n, v) in &mut fields {
    if n == "content-length" {
      *v = String::from(content_length);
    }
  }
  FieldListOracle::from_pairs(fields)
}

/// Deterministic 256-block changing-header corpus (6c, 6d changing, 7c changing):
/// starts from the 18 lines of `request.txt`, varying `:path`, a 32-octet
/// `x-api-token`, and an `x-timestamp` on every block to exercise dynamic-table
/// churn and eviction as an exchange API does.
pub fn changing_request_oracles() -> Vec<FieldListOracle> {
  let base = request_oracle().fields;
  let mut out = Vec::with_capacity(CHANGING_BLOCKS);
  for i in 0..CHANGING_BLOCKS {
    let mut fields = base.clone();
    for (n, v) in &mut fields {
      if n == ":path" {
        *v = format!("/v1/orders?symbol=BTC-USD&seq={i:04}");
      }
    }
    // 32-octet deterministic hex token derived via SplitMix64.
    let z1 = splitmix64((i as u64).wrapping_add(0x9e37_79b9_7f4a_7c15));
    let z2 = splitmix64(z1 ^ 0xbf58_476d_1ce4_e5b9);
    let token = format!("{z1:016x}{z2:016x}");
    debug_assert_eq!(token.len(), 32);
    let ts = format!("{}", 1_798_329_600_000u64 + (i as u64) * 37);
    fields.push((String::from("x-api-token"), token));
    fields.push((String::from("x-timestamp"), ts));
    out.push(FieldListOracle::from_pairs(fields));
  }
  out
}

#[inline]
fn splitmix64(mut x: u64) -> u64 {
  x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
  x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
  x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
  x ^ (x >> 31)
}

/// 1 KiB (1,024-octet) realistic HTTP header value from `perf/fixtures/semantics/long_value.txt`.
pub fn huffman_value_1k() -> &'static [u8] {
  assert!(LONG_VALUE_SRC.len() >= HUFFMAN_VALUE_LEN);
  &LONG_VALUE_SRC[..HUFFMAN_VALUE_LEN]
}

/// 400-octet deterministic response body and its FNV-1a checksum.
pub fn exchange_body_400() -> (Vec<u8>, u64) {
  let body = tile_bytes(BINARY_BLOCK, EXCHANGE_BODY_LEN);
  let hash = fnv1a_slice(&body);
  (body, hash)
}

/// 1 MiB deterministic body and its FNV-1a checksum.
pub fn bulk_body_1m() -> (Vec<u8>, u64) {
  let body = tile_bytes(BINARY_BLOCK, BULK_BODY_LEN);
  let hash = fnv1a_slice(&body);
  (body, hash)
}
