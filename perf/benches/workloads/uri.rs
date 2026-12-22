//! W9: uri-proto's endpoint parser, relative-reference joiner, target writer, strict
//! percent-encoder, reference resolver, normaliser, and streaming equivalence comparator.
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
//! - `pct_encode_to_cow` percent-encodes the same `n` query parameter values through
//!   [`pct::encode_to_cow`] under [`EncodeSet::UNRESERVED`], exercising both the zero-allocation
//!   `Cow::Borrowed` fast path and the heap-allocated `Cow::Owned` path; `hi` (`n = 32`) cycles the
//!   16 values twice.
//! - `endpoint_join` joins `n` accepted relative references (8 to 60 bytes) from
//!   `perf/fixtures/uri/references.txt` onto a [`BaseEndpoint`] via [`BaseEndpoint::join`];
//!   `hi` (`n = 32`) cycles the 16 fixtures twice.
//! - `request_target_write` writes the [`RequestTarget`] of `n` endpoints from
//!   `perf/fixtures/uri/endpoints.txt` into one caller-owned buffer via
//!   [`RequestTarget::write_into`], including bare-query endpoints without contiguous target text;
//!   `hi` (`n = 32`) cycles the 16 endpoints twice.
//! - `uri_resolve_into` resolves `n` `(base, Location)` pairs from `perf/fixtures/uri/phase2.txt`
//!   into one caller-owned scratch buffer via [`Uri::resolve_into`], spanning relative paths,
//!   `../`, `/abs`, `?q`, `#frag`, `//host`, and absolute/strict `http:` references; `hi` (`n = 32`)
//!   cycles the 16 pairs twice.
//! - `uri_normalize_into` normalises `n` URIs from `perf/fixtures/uri/phase2.txt` under
//!   [`NormalizeMode::Scheme`] into one caller-owned scratch buffer via [`Uri::normalize_into`],
//!   covering mixed-case scheme/host, default/empty/zero-padded ports, empty paths, unreserved
//!   percent-decoding, IPv6 hex case, and dot-segment removal; `hi` (`n = 32`) cycles the 16 URIs
//!   twice.
//! - `uri_eq_normalized` compares `n` equivalent and non-equivalent URI pairs from
//!   `perf/fixtures/uri/phase2.txt` under [`NormalizeMode::Scheme`] via [`Uri::eq_normalized`]
//!   without allocation; `hi` (`n = 32`) cycles the 16 pairs twice.

use std::{borrow::Cow, hint::black_box};

use uri_proto::{
  BaseEndpoint, Endpoint, NormalizeMode, RequestTarget, Uri, UriRef,
  pct::{self, EncodeSet},
};

use super::{Region, lines};

const ENDPOINTS: &str = include_str!("../../fixtures/uri/endpoints.txt");
const REFERENCES: &str = include_str!("../../fixtures/uri/references.txt");
const PHASE2: &str = include_str!("../../fixtures/uri/phase2.txt");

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

pub(super) fn pct_encode_to_cow(n: usize, region: &mut Region<'_>) {
  let values: Vec<&[u8]> = QUERY_VALUES.iter().copied().cycle().take(n).collect();
  assert_eq!(values.len(), n);
  let mut borrowed = 0usize;
  let mut owned = 0usize;
  let mut expected_total = 0usize;
  for &value in &values {
    let encoded = pct::encode_to_cow(value, EncodeSet::UNRESERVED);
    match encoded {
      Cow::Borrowed(_) => borrowed += 1,
      Cow::Owned(_) => owned += 1,
    }
    let need = pct::encoded_len(value, EncodeSet::UNRESERVED)
      .expect("query value encoded length fits usize");
    assert_eq!(encoded.len(), need);
    expected_total += need;
  }
  assert!(borrowed > 0 && owned > 0);
  assert_eq!(encode_values_to_cow(&values), expected_total);
  region(&mut || {
    black_box(encode_values_to_cow(black_box(&values)));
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

struct Phase2Row<'a> {
  base: &'a str,
  location: &'a str,
  resolved: &'a str,
  norm_input: &'a str,
  normalized: &'a str,
  eq_a: &'a str,
  eq_b: &'a str,
  eq_expected: bool,
}

fn phase2_rows() -> Vec<Phase2Row<'static>> {
  let rows: Vec<Phase2Row<'static>> = lines(PHASE2)
    .map(|line| {
      let mut cols = line.split('\t');
      let base = cols.next().expect("phase2 row has base");
      let location = cols.next().expect("phase2 row has location");
      let resolved = cols.next().expect("phase2 row has resolved");
      let norm_input = cols.next().expect("phase2 row has norm_input");
      let normalized = cols.next().expect("phase2 row has normalized");
      let eq_a = cols.next().expect("phase2 row has eq_a");
      let eq_b = cols.next().expect("phase2 row has eq_b");
      let eq_expected = match cols.next().expect("phase2 row has eq_expected") {
        "true" => true,
        "false" => false,
        other => panic!("invalid phase2 eq_expected boolean: {other}"),
      };
      assert!(
        cols.next().is_none(),
        "phase2 row has unexpected extra column"
      );
      Phase2Row {
        base,
        location,
        resolved,
        norm_input,
        normalized,
        eq_a,
        eq_b,
        eq_expected,
      }
    })
    .collect();
  assert_eq!(rows.len(), 16, "the phase2 fixture holds 16 vectors");
  rows
}

pub(super) fn resolve_into(n: usize, region: &mut Region<'_>) {
  let rows = phase2_rows();
  let cases: Vec<(Uri<'_>, UriRef<'_>, &str)> = rows
    .iter()
    .cycle()
    .take(n)
    .map(|row| {
      let base = Uri::parse(row.base).expect("every perf phase2 base URI is valid");
      let reference = UriRef::parse(row.location).expect("every perf phase2 Location is valid");
      (base, reference, row.resolved)
    })
    .collect();
  assert_eq!(cases.len(), n);
  let max_need = cases
    .iter()
    .map(|(base, reference, _)| base.resolved_max_len(*reference))
    .max()
    .unwrap_or(0);
  let mut out = vec![0u8; max_need];
  for &(base, reference, expected) in &cases {
    let resolved = base
      .resolve_into(reference, &mut out)
      .expect("every perf phase2 resolution pair succeeds");
    assert_eq!(resolved.as_str(), expected);
  }
  let pairs: Vec<(Uri<'_>, UriRef<'_>)> = cases
    .iter()
    .map(|&(base, reference, _)| (base, reference))
    .collect();
  let expected_total: usize = cases.iter().map(|&(_, _, expected)| expected.len()).sum();
  assert_eq!(resolve_all(&pairs, &mut out), expected_total);
  region(&mut || {
    black_box(resolve_all(black_box(&pairs), &mut out));
  });
}

pub(super) fn normalize_into(n: usize, region: &mut Region<'_>) {
  let rows = phase2_rows();
  let cases: Vec<(Uri<'_>, &str)> = rows
    .iter()
    .cycle()
    .take(n)
    .map(|row| {
      let uri = Uri::parse(row.norm_input).expect("every perf phase2 normalize URI is valid");
      (uri, row.normalized)
    })
    .collect();
  assert_eq!(cases.len(), n);
  let max_need = cases
    .iter()
    .map(|(uri, _)| uri.normalized_max_len(NormalizeMode::Scheme))
    .max()
    .unwrap_or(0);
  let mut out = vec![0u8; max_need];
  for &(uri, expected) in &cases {
    let normalized = uri
      .normalize_into(NormalizeMode::Scheme, &mut out)
      .expect("every perf phase2 normalization URI succeeds");
    assert_eq!(normalized.as_str(), expected);
  }
  let uris: Vec<Uri<'_>> = cases.iter().map(|&(uri, _)| uri).collect();
  let expected_total: usize = cases.iter().map(|&(_, expected)| expected.len()).sum();
  assert_eq!(normalize_all(&uris, &mut out), expected_total);
  region(&mut || {
    black_box(normalize_all(black_box(&uris), &mut out));
  });
}

pub(super) fn eq_normalized(n: usize, region: &mut Region<'_>) {
  let rows = phase2_rows();
  let cases: Vec<(Uri<'_>, Uri<'_>, bool)> = rows
    .iter()
    .cycle()
    .take(n)
    .map(|row| {
      let a = Uri::parse(row.eq_a).expect("every perf phase2 eq_a URI is valid");
      let b = Uri::parse(row.eq_b).expect("every perf phase2 eq_b URI is valid");
      (a, b, row.eq_expected)
    })
    .collect();
  assert_eq!(cases.len(), n);
  for &(a, b, expected) in &cases {
    assert_eq!(a.eq_normalized(&b, NormalizeMode::Scheme), expected);
    assert_eq!(b.eq_normalized(&a, NormalizeMode::Scheme), expected);
  }
  let pairs: Vec<(Uri<'_>, Uri<'_>)> = cases.iter().map(|&(a, b, _)| (a, b)).collect();
  let expected_matches = cases.iter().filter(|&&(_, _, eq)| eq).count();
  assert!(expected_matches > 0 && expected_matches < n);
  assert_eq!(eq_all(&pairs), expected_matches);
  region(&mut || {
    black_box(eq_all(black_box(&pairs)));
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

fn encode_values_to_cow(values: &[&[u8]]) -> usize {
  let mut written = 0;
  for &value in values {
    let encoded = pct::encode_to_cow(black_box(value), EncodeSet::UNRESERVED);
    written += black_box(encoded.as_ref()).len();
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

fn resolve_all(pairs: &[(Uri<'_>, UriRef<'_>)], out: &mut [u8]) -> usize {
  let mut written = 0;
  for &(base, reference) in pairs {
    let resolved = black_box(base)
      .resolve_into(black_box(reference), out)
      .expect("the perf scratch buffer fits every resolved URI");
    written += resolved.as_str().len();
  }
  written
}

fn normalize_all(uris: &[Uri<'_>], out: &mut [u8]) -> usize {
  let mut written = 0;
  for &uri in uris {
    let normalized = black_box(uri)
      .normalize_into(NormalizeMode::Scheme, out)
      .expect("the perf scratch buffer fits every normalized URI");
    written += normalized.as_str().len();
  }
  written
}

fn eq_all(pairs: &[(Uri<'_>, Uri<'_>)]) -> usize {
  let mut matches = 0;
  for &(a, b) in pairs {
    if black_box(a).eq_normalized(black_box(&b), NormalizeMode::Scheme) {
      matches += 1;
    }
  }
  matches
}
