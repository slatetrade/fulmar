//! W9: `iri-proto`'s RFC 3987 parser, §3.1/§3.2 IRI/URI conversions, §6.5 reference
//! resolution, §5.3 normalisation, and bufferless `eq_normalized`.
//!
//! - `iri_parse` parses `n` mixed ASCII and multi-byte UTF-8 IRIs from
//!   `perf/fixtures/iri/iris.txt` via [`Iri::parse`], reading scheme, host, and path
//!   lengths; `hi` (`n = 32`) cycles the 16 fixtures twice.
//! - `iri_to_uri` maps `n` pre-parsed IRIs from `perf/fixtures/iri/iris.txt` to
//!   validated RFC 3986 URIs inside a caller-owned scratch buffer via [`Iri::to_uri_into`].
//! - `iri_from_uri` converts `n` pre-parsed RFC 3986 URIs from
//!   `perf/fixtures/iri/uris.txt` to RFC 3987 IRIs inside a caller-owned scratch buffer
//!   via [`Iri::from_uri_into`].
//! - `iri_resolve_into` resolves `n` pre-parsed internationalised references from
//!   `perf/fixtures/iri/references.txt` against a fixed base IRI into a caller-owned
//!   scratch buffer via [`Iri::resolve_into`].
//! - `iri_normalize_into` normalises `n` pre-parsed IRIs from
//!   `perf/fixtures/iri/normalize.txt` under [`NormalizeMode::Scheme`] into a
//!   caller-owned scratch buffer via [`Iri::normalize_into`].
//! - `iri_eq_normalized` compares `n` equivalent `(unnormalized, normalized)` IRI pairs
//!   built from `perf/fixtures/iri/normalize.txt` under [`NormalizeMode::Scheme`] via
//!   bufferless [`Iri::eq_normalized`].

use std::hint::black_box;

use iri_proto::{Iri, IriRef, NormalizeMode, uri::Uri};

use super::{Region, lines};

const IRIS: &str = include_str!("../../fixtures/iri/iris.txt");
const URIS: &str = include_str!("../../fixtures/iri/uris.txt");
const REFERENCES: &str = include_str!("../../fixtures/iri/references.txt");
const NORMALIZE: &str = include_str!("../../fixtures/iri/normalize.txt");

pub(super) fn parse(n: usize, region: &mut Region<'_>) {
  let corpus: Vec<&str> = lines(IRIS).collect();
  assert_eq!(corpus.len(), 16, "the iris fixture holds 16 IRIs");
  let inputs: Vec<&str> = corpus.iter().copied().cycle().take(n).collect();
  assert_eq!(inputs.len(), n);
  assert!(parse_iris(&inputs) > 0);
  region(&mut || {
    black_box(parse_iris(black_box(&inputs)));
  });
}

pub(super) fn to_uri(n: usize, region: &mut Region<'_>) {
  let corpus: Vec<&str> = lines(IRIS).collect();
  assert_eq!(corpus.len(), 16, "the iris fixture holds 16 IRIs");
  let iris: Vec<Iri<'_>> = corpus
    .iter()
    .copied()
    .cycle()
    .take(n)
    .map(|raw| Iri::parse(raw).expect("every perf IRI fixture is valid"))
    .collect();
  assert_eq!(iris.len(), n);
  let max_need = iris.iter().map(Iri::uri_len).max().unwrap_or(0);
  let expected_total: usize = iris.iter().map(Iri::uri_len).sum();
  let mut out = vec![0u8; max_need];
  assert_eq!(map_to_uris(&iris, &mut out), expected_total);
  region(&mut || {
    black_box(map_to_uris(black_box(&iris), &mut out));
  });
}

pub(super) fn from_uri(n: usize, region: &mut Region<'_>) {
  let corpus: Vec<&str> = lines(URIS).collect();
  assert_eq!(corpus.len(), 16, "the uris fixture holds 16 URIs");
  let uris: Vec<Uri<'_>> = corpus
    .iter()
    .copied()
    .cycle()
    .take(n)
    .map(|raw| Uri::parse(raw).expect("every perf URI fixture is valid"))
    .collect();
  assert_eq!(uris.len(), n);
  let max_need = uris
    .iter()
    .copied()
    .map(Iri::from_uri_len)
    .max()
    .unwrap_or(0);
  let expected_total: usize = uris.iter().copied().map(Iri::from_uri_len).sum();
  let mut out = vec![0u8; max_need];
  assert_eq!(convert_from_uris(&uris, &mut out), expected_total);
  region(&mut || {
    black_box(convert_from_uris(black_box(&uris), &mut out));
  });
}

pub(super) fn resolve_into(n: usize, region: &mut Region<'_>) {
  let corpus: Vec<&str> = lines(REFERENCES).collect();
  assert_eq!(
    corpus.len(),
    16,
    "the references fixture holds 16 IRI references"
  );
  let base =
    Iri::parse("https://résumé.example.org/α/β/γ?base=1#top").expect("base IRI fixture is valid");
  let refs: Vec<IriRef<'_>> = corpus
    .iter()
    .copied()
    .cycle()
    .take(n)
    .map(|raw| IriRef::parse(raw).expect("every perf IRI reference fixture is valid"))
    .collect();
  assert_eq!(refs.len(), n);
  let max_need = refs
    .iter()
    .copied()
    .map(|r| base.resolved_max_len(r))
    .max()
    .unwrap_or(0);
  let mut out = vec![0u8; max_need];
  assert!(resolve_refs(&base, &refs, &mut out) > 0);
  region(&mut || {
    black_box(resolve_refs(black_box(&base), black_box(&refs), &mut out));
  });
}

pub(super) fn normalize_into(n: usize, region: &mut Region<'_>) {
  let corpus: Vec<&str> = lines(NORMALIZE).collect();
  assert_eq!(corpus.len(), 16, "the normalize fixture holds 16 IRIs");
  let iris: Vec<Iri<'_>> = corpus
    .iter()
    .copied()
    .cycle()
    .take(n)
    .map(|raw| Iri::parse(raw).expect("every perf normalize IRI fixture is valid"))
    .collect();
  assert_eq!(iris.len(), n);
  let max_need = iris
    .iter()
    .map(|iri| iri.normalized_max_len(NormalizeMode::Scheme))
    .max()
    .unwrap_or(0);
  let mut out = vec![0u8; max_need];
  assert!(normalize_iris(&iris, &mut out) > 0);
  region(&mut || {
    black_box(normalize_iris(black_box(&iris), &mut out));
  });
}

pub(super) fn eq_normalized(n: usize, region: &mut Region<'_>) {
  let corpus: Vec<&str> = lines(NORMALIZE).collect();
  assert_eq!(corpus.len(), 16, "the normalize fixture holds 16 IRIs");
  let lhs_all: Vec<Iri<'_>> = corpus
    .iter()
    .copied()
    .map(|raw| Iri::parse(raw).expect("every perf normalize IRI fixture is valid"))
    .collect();
  let rhs_owned: Vec<String> = lhs_all
    .iter()
    .map(|iri| {
      iri
        .normalize_to_string(NormalizeMode::Scheme)
        .expect("every perf normalize IRI fixture normalises cleanly")
    })
    .collect();
  let rhs_all: Vec<Iri<'_>> = rhs_owned
    .iter()
    .map(|s| Iri::parse(s).expect("normalised IRI is valid"))
    .collect();
  let pairs: Vec<(Iri<'_>, Iri<'_>)> = lhs_all
    .iter()
    .copied()
    .zip(rhs_all.iter().copied())
    .cycle()
    .take(n)
    .collect();
  assert_eq!(pairs.len(), n);
  assert_eq!(compare_normalized(&pairs), n);
  region(&mut || {
    black_box(compare_normalized(black_box(&pairs)));
  });
}

fn parse_iris(inputs: &[&str]) -> usize {
  let mut seen = 0;
  for &raw in inputs {
    let iri = Iri::parse(black_box(raw)).expect("every perf IRI fixture is valid");
    let host_len = iri.authority().map_or(0, |a| a.host_str().len());
    seen += iri.scheme().len() + host_len + iri.path().len();
  }
  seen
}

fn map_to_uris(iris: &[Iri<'_>], out: &mut [u8]) -> usize {
  let mut written = 0;
  for &iri in iris {
    let uri = black_box(iri)
      .to_uri_into(out)
      .expect("the perf scratch buffer fits every mapped URI");
    written += uri.as_str().len();
  }
  written
}

fn convert_from_uris(uris: &[Uri<'_>], out: &mut [u8]) -> usize {
  let mut written = 0;
  for &u in uris {
    let iri = Iri::from_uri_into(black_box(u), out)
      .expect("the perf scratch buffer fits every converted IRI");
    written += iri.as_str().len();
  }
  written
}

fn resolve_refs(base: &Iri<'_>, refs: &[IriRef<'_>], out: &mut [u8]) -> usize {
  let mut written = 0;
  for &reference in refs {
    let resolved = base
      .resolve_into(black_box(reference), out)
      .expect("the perf scratch buffer fits every resolved IRI");
    written += resolved.as_str().len();
  }
  written
}

fn normalize_iris(iris: &[Iri<'_>], out: &mut [u8]) -> usize {
  let mut written = 0;
  for &iri in iris {
    let normalized = black_box(iri)
      .normalize_into(NormalizeMode::Scheme, out)
      .expect("the perf scratch buffer fits every normalised IRI");
    written += normalized.as_str().len();
  }
  written
}

fn compare_normalized(pairs: &[(Iri<'_>, Iri<'_>)]) -> usize {
  let mut equal = 0;
  for &(lhs, rhs) in pairs {
    if black_box(lhs).eq_normalized(black_box(&rhs), NormalizeMode::Scheme) {
      equal += 1;
    }
  }
  equal
}
