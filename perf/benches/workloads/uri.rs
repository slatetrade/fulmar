//! W9: uri-proto's endpoint parser, relative-reference joiner, target writer, and strict
//! percent-encoder.
//!
//! - `uri_endpoint_parse` parses `n` HTTP(S)/WS(S) endpoint URLs (20 to 120 bytes) through
//!   [`Endpoint::parse`], reading each endpoint's port, dial host, and path-and-query. The 16
//!   fixtures in `perf/fixtures/uri/endpoints.txt` span `http`, `https`, `ws`, and `wss`,
//!   registered names, IPv4, and IPv6 literals, explicit and default ports, bare queries, and
//!   percent-encoded query strings; `hi` (`n = 32`) cycles the 16 fixtures twice so both sizes
//!   measure the same URL distribution.
//! - `pct_encode_unreserved` percent-encodes `n` query parameter values into a caller-owned
//!   scratch buffer through [`pct::encode_into`] under [`EncodeSet::UNRESERVED`]; `hi` (`n = 32`)
//!   cycles the 16 values twice so both sizes measure the same value mix and escape density.
//! - `endpoint_join` joins `n` accepted relative references (8 to 60 bytes) from
//!   `perf/fixtures/uri/references.txt` onto a [`BaseEndpoint`] via [`BaseEndpoint::join`];
//!   `hi` (`n = 32`) cycles the 16 fixtures twice.
//! - `request_target_write` writes the [`RequestTarget`] of `n` endpoints from
//!   `perf/fixtures/uri/endpoints.txt` into one caller-owned buffer via
//!   [`RequestTarget::write_into`], including bare-query endpoints without contiguous target text;
//!   `hi` (`n = 32`) cycles the 16 endpoints twice.

use std::hint::black_box;

use uri_proto::{
  BaseEndpoint, Endpoint, RequestTarget,
  pct::{self, EncodeSet},
};

use super::{Region, lines};

const ENDPOINTS: &str = include_str!("../../fixtures/uri/endpoints.txt");
const REFERENCES: &str = include_str!("../../fixtures/uri/references.txt");

const QUERY_VALUES: &[&[u8]] = &[
  b"BTC-USD",
  b"bot:ord 1/BTC+ETH~_-.",
  b"2026-12-18T04:47:00Z",
  b"Alice Pleasance Liddell",
  b"a&b=c+d",
  b"limit_100",
  b"edge-node-04/eu-west-1",
  b"price>=92311.42&qty=0.5",
  b"caf\xC3\xA9 & cr\xC3\xA8me",
  b"orders:cancel?all=true",
  b"session_id_0123456789abcdef",
  b"100% pure/raw+value",
  b"user@example.com",
  b"v1.2.3-rc_1~build",
  b"filter=(status=open|filled)",
  b"tag[0]=alpha&tag[1]=beta",
];

pub(super) fn endpoint_parse(n: usize, region: &mut Region<'_>) {
  let corpus: Vec<&str> = lines(ENDPOINTS).collect();
  assert_eq!(corpus.len(), 16, "the endpoints fixture holds 16 URLs");
  for &url in &corpus {
    assert!(
      (20..=120).contains(&url.len()),
      "perf endpoint URL length {} is outside 20..=120: {url}",
      url.len()
    );
  }
  let urls: Vec<&str> = corpus.iter().copied().cycle().take(n).collect();
  assert_eq!(urls.len(), n);
  assert!(parse_endpoints(&urls) > 0);
  region(&mut || {
    black_box(parse_endpoints(black_box(&urls)));
  });
}

pub(super) fn pct_encode_unreserved(n: usize, region: &mut Region<'_>) {
  let values: Vec<&[u8]> = QUERY_VALUES.iter().copied().cycle().take(n).collect();
  assert_eq!(values.len(), n);
  let max_need = values
    .iter()
    .map(|value| {
      pct::encoded_len(value, EncodeSet::UNRESERVED).expect("query value encoded length fits usize")
    })
    .max()
    .unwrap_or(0);
  let expected_total: usize = values
    .iter()
    .map(|value| {
      pct::encoded_len(value, EncodeSet::UNRESERVED).expect("query value encoded length fits usize")
    })
    .sum();
  let mut out = vec![0u8; max_need];
  assert_eq!(encode_values(&values, &mut out), expected_total);
  region(&mut || {
    black_box(encode_values(black_box(&values), &mut out));
  });
}

pub(super) fn endpoint_join(n: usize, region: &mut Region<'_>) {
  let corpus: Vec<&str> = lines(REFERENCES).collect();
  assert_eq!(
    corpus.len(),
    16,
    "the references fixture holds 16 relative references"
  );
  let base = BaseEndpoint::parse("https://api.example.com/v1").expect("base endpoint is valid");
  for &reference in &corpus {
    assert!(
      (8..=60).contains(&reference.len()),
      "perf reference length {} is outside 8..=60: {reference}",
      reference.len()
    );
    base
      .join(reference)
      .expect("every perf relative reference is accepted");
  }
  let refs: Vec<&str> = corpus.iter().copied().cycle().take(n).collect();
  assert_eq!(refs.len(), n);
  assert!(join_references(&base, &refs) > 0);
  region(&mut || {
    black_box(join_references(black_box(&base), black_box(&refs)));
  });
}

pub(super) fn request_target_write(n: usize, region: &mut Region<'_>) {
  let corpus: Vec<&str> = lines(ENDPOINTS).collect();
  assert_eq!(corpus.len(), 16, "the endpoints fixture holds 16 URLs");
  let targets: Vec<RequestTarget<'_>> = corpus
    .iter()
    .copied()
    .cycle()
    .take(n)
    .map(|url| {
      Endpoint::parse(url)
        .expect("every perf endpoint URL is valid")
        .request_target()
    })
    .collect();
  assert_eq!(targets.len(), n);
  assert!(
    targets.iter().any(|target| target.as_str().is_none()),
    "the endpoints fixture includes at least one bare-query endpoint"
  );
  let max_need = targets
    .iter()
    .map(RequestTarget::rendered_len)
    .max()
    .unwrap_or(0);
  let expected_total: usize = targets.iter().map(RequestTarget::rendered_len).sum();
  let mut out = vec![0u8; max_need];
  assert_eq!(write_targets(&targets, &mut out), expected_total);
  region(&mut || {
    black_box(write_targets(black_box(&targets), &mut out));
  });
}

fn parse_endpoints(urls: &[&str]) -> usize {
  let mut seen = 0;
  for &url in urls {
    let endpoint = Endpoint::parse(black_box(url)).expect("every perf endpoint URL is valid");
    seen += usize::from(endpoint.port())
      + endpoint.host_for_dial().len()
      + endpoint.path_and_query().len();
  }
  seen
}

fn encode_values(values: &[&[u8]], out: &mut [u8]) -> usize {
  let mut written = 0;
  for &value in values {
    written += pct::encode_into(black_box(value), EncodeSet::UNRESERVED, out)
      .expect("the perf scratch buffer fits every encoded query value");
  }
  written
}

fn join_references(base: &BaseEndpoint<'_>, refs: &[&str]) -> usize {
  let mut seen = 0;
  for &reference in refs {
    let joined = base
      .join(black_box(reference))
      .expect("every perf relative reference is accepted");
    seen += joined.rendered_len();
  }
  seen
}

fn write_targets(targets: &[RequestTarget<'_>], out: &mut [u8]) -> usize {
  let mut written = 0;
  for &target in targets {
    written += black_box(target)
      .write_into(out)
      .expect("the perf scratch buffer fits every request target");
  }
  written
}
