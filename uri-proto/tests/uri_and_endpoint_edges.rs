//! Integration tests for RFC 3986 URI parsing, IPv4/IPv6 host classification
//! and normalization, reference resolution, and HTTP(S) endpoint profile edges.

#![forbid(unsafe_code)]

use uri_proto::{
  Authority, BaseEndpoint, Endpoint, EndpointErrorKind, Host, JoinErrorKind, NormalizeMode, Uri,
  UriRef, validate,
};

#[test]
fn http_endpoint_rejects_empty_host_variants() {
  for input in [
    "http://",
    "http:///p",
    "http://:80/",
    "http://:80",
    "HTTP:///",
  ] {
    let err = Endpoint::parse(input).expect_err("empty http host must be rejected");
    assert_eq!(
      err.kind(),
      EndpointErrorKind::EmptyHost,
      "input {input:?} should fail with EmptyHost"
    );
  }

  let err = Endpoint::parse("http://user:pass@/p")
    .expect_err("http URI with userinfo and empty host must be rejected");
  assert_eq!(err.kind(), EndpointErrorKind::Userinfo);
}

#[test]
fn http_and_https_endpoints_reject_userinfo() {
  for (input, expected_at) in [
    ("http://user@example.com/", 7),
    ("http://user:pass@example.com/p", 7),
    ("http://@example.com/", 7),
    ("HTTP://u@example.com/a?b=1", 7),
    ("https://user@example.com/", 8),
    ("https://user:pass@example.com:8443/p", 8),
    ("https://@example.com/", 8),
    ("HTTPS://u:p@example.com/", 8),
  ] {
    let err = Endpoint::parse(input).expect_err("userinfo in HTTP(S) endpoint must be rejected");
    assert_eq!(
      err.kind(),
      EndpointErrorKind::Userinfo,
      "input {input:?} should fail with Userinfo"
    );
    assert_eq!(err.at(), expected_at, "offset mismatch for {input:?}");
  }
}

#[test]
fn scheme_delimiter_inside_query_stays_query_data() {
  let rel = UriRef::parse("/foo?query=http://bad").expect("valid relative reference");
  assert!(rel.is_relative());
  assert_eq!(rel.scheme(), None);
  assert!(rel.authority().is_none());
  assert_eq!(rel.path(), "/foo");
  assert_eq!(rel.query(), Some("query=http://bad"));
  assert_eq!(rel.fragment(), None);

  let q_only = UriRef::parse("?next=https://other.example/a").expect("valid query-only ref");
  assert!(q_only.is_relative());
  assert_eq!(q_only.scheme(), None);
  assert!(q_only.authority().is_none());
  assert_eq!(q_only.path(), "");
  assert_eq!(q_only.query(), Some("next=https://other.example/a"));

  let abs = Uri::parse("http://h/r?url=http://h2/x?a=b#frag").expect("valid absolute URI");
  assert_eq!(abs.scheme(), "http");
  assert_eq!(abs.authority().expect("authority").host_str(), "h");
  assert_eq!(abs.path(), "/r");
  assert_eq!(abs.query(), Some("url=http://h2/x?a=b"));
  assert_eq!(abs.fragment(), Some("frag"));
}

#[test]
fn ipv4_like_hosts_with_leading_dot_or_empty_label_classify_as_reg_name() {
  for reg in [
    ".1.2.3.4",
    "255.0..1",
    "1..2.3",
    "1.2.3.",
    "01.2.3.4",
    "256.0.0.1",
    "1.2.3",
    "1.2.3.4.5",
  ] {
    let auth = Authority::parse(reg).expect("valid reg-name authority");
    assert!(
      matches!(auth.host(), Host::RegName(h) if h == reg),
      "authority host {reg:?} must classify as RegName"
    );

    let full = format!("http://{reg}/p");
    let uri = Uri::parse(&full).expect("valid URI with reg-name");
    assert!(
      matches!(uri.authority().expect("authority").host(), Host::RegName(h) if h == reg),
      "URI host {reg:?} must classify as RegName"
    );
  }

  for ipv4 in ["0.0.0.0", "1.2.3.4", "255.0.0.1", "255.255.255.255"] {
    let auth = Authority::parse(ipv4).expect("valid IPv4 authority");
    assert!(
      matches!(auth.host(), Host::Ipv4(h) if h == ipv4),
      "host {ipv4:?} must classify as Ipv4"
    );
  }
}

#[test]
fn ipv6_normalization_lowercases_hex_without_rfc5952_recompression() {
  let mut buf = [0u8; 128];

  let u1 = Uri::parse("HTTP://[2001:0DB8:0000:0000:0000::0001]/p").expect("valid IPv6 URI");
  let n1 = u1
    .normalize_into(NormalizeMode::Syntax, &mut buf)
    .expect("syntax normalize");
  assert_eq!(n1.as_str(), "http://[2001:0db8:0000:0000:0000::0001]/p");

  let u2 = Uri::parse("HTTP://[0:0:0:0:0:0:0:1]:80/p").expect("valid uncompressed IPv6 URI");
  let n2 = u2
    .normalize_into(NormalizeMode::Scheme, &mut buf)
    .expect("scheme normalize");
  assert_eq!(n2.as_str(), "http://[0:0:0:0:0:0:0:1]/p");

  let ep = Endpoint::parse("HTTPS://[0000:0000:0000:0000:0000:0000:0000:000A]:443")
    .expect("valid IPv6 endpoint");
  let nep = ep.normalize_into(&mut buf).expect("endpoint normalize");
  assert_eq!(
    nep.as_str(),
    "https://[0000:0000:0000:0000:0000:0000:0000:000a]/"
  );
}

#[test]
fn resolution_treats_percent_encoded_slashes_as_opaque_segment_bytes() {
  let mut buf = [0u8; 128];

  for (base_str, rel_str, expected) in [
    ("http://h/a%2fb/", "../c", "http://h/c"),
    ("http://h/a%2Fb/", "../c", "http://h/c"),
    (
      "http://h/1/2/3",
      "./a%2f../../b/..%2fc",
      "http://h/1/2/b/..%2fc",
    ),
    ("http://h/dir/sub", "x%2fy/../z", "http://h/dir/z"),
  ] {
    let base = Uri::parse(base_str).expect("valid base URI");
    let rel = UriRef::parse(rel_str).expect("valid relative reference");
    let resolved = base.resolve_into(rel, &mut buf).expect("resolve_into");
    assert_eq!(
      resolved.as_str(),
      expected,
      "base={base_str:?} rel={rel_str:?}"
    );
  }
}

#[test]
fn asterisk_parses_as_relative_path_in_uri_ref_and_fails_absolute_uri() {
  let r = UriRef::parse("*").expect("'*' is a valid RFC 3986 relative-path reference");
  assert!(r.is_relative());
  assert!(r.as_uri().is_none());
  assert_eq!(r.scheme(), None);
  assert!(r.authority().is_none());
  assert_eq!(r.path(), "*");
  assert_eq!(r.query(), None);
  assert_eq!(r.fragment(), None);

  assert!(Uri::parse("*").is_err());
  assert!(validate::origin_form("*").is_err());
}

#[test]
fn base_endpoint_join_preserves_trailing_and_interior_double_slashes() {
  let base = BaseEndpoint::parse("https://api.example.com/v1").expect("valid base endpoint");
  let mut buf = [0u8; 128];

  for (rel, expected_uri, expected_target) in [
    ("a//", "https://api.example.com/v1/a//", "/v1/a//"),
    ("a//b", "https://api.example.com/v1/a//b", "/v1/a//b"),
    (
      "a///b//?k=v",
      "https://api.example.com/v1/a///b//?k=v",
      "/v1/a///b//?k=v",
    ),
  ] {
    let joined = base.join(rel).expect("join must succeed");
    let n = joined.write_into(&mut buf).expect("write_into");
    assert_eq!(
      core::str::from_utf8(&buf[..n]).expect("utf8"),
      expected_uri,
      "joined URI for {rel:?}"
    );
    assert_eq!(
      joined.target().to_string(),
      expected_target,
      "joined target for {rel:?}"
    );
  }

  let err = base
    .join("//other.example.com/p")
    .expect_err("leading '//' network-path must be rejected");
  assert_eq!(err.kind(), JoinErrorKind::NetworkPath);
  assert_eq!(err.at(), 0);
}
