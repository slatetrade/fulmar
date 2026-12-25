use super::*;
use crate::{Method, Request};
use std::collections::HashSet;

#[test]
fn origins_compare_in_normal_form() {
  let origin = |uri| Origin::parse(uri).unwrap();
  for (one, other) in [
    ("HTTPS://Example.COM:443/x", "https://example.com"),
    ("http://h?q", "http://H:80/"),
    ("http://h:/", "http://h"),
    ("https://h:0443", "https://h"),
    ("https://[2001:DB8::1]:8443", "https://[2001:db8::1]:8443/a"),
  ] {
    assert_eq!(origin(one), origin(other));
    let both = HashSet::from([origin(one), origin(other)]);
    assert_eq!(both.len(), 1, "the hashes differ");
  }

  let all = [
    "https://example.com",
    "http://example.com",
    "https://example.com:444",
    "http://example.com:443",
    "https://www.example.com",
    "https://10.0.0.1",
    "https://[::1]",
  ];
  let all_different: HashSet<_> = all.into_iter().map(origin).collect();
  assert_eq!(all_different.len(), all.len());
}

#[test]
fn an_origin_has_the_parts_of_its_uri() {
  for (uri, scheme, host, port, printed) in [
    (
      "https://Example.com/a?b",
      Scheme::Https,
      "example.com",
      443,
      "https://example.com",
    ),
    ("http://h:8080", Scheme::Http, "h", 8080, "http://h:8080"),
    ("http://h:443", Scheme::Http, "h", 443, "http://h:443"),
    (
      "http://10.0.0.1:80",
      Scheme::Http,
      "10.0.0.1",
      80,
      "http://10.0.0.1",
    ),
    ("https://[::1]", Scheme::Https, "::1", 443, "https://[::1]"),
    (
      "https://[FE80::1]:8443",
      Scheme::Https,
      "fe80::1",
      8443,
      "https://[fe80::1]:8443",
    ),
  ] {
    let origin = Origin::parse(uri).unwrap();
    assert_eq!(origin.scheme(), scheme);
    assert_eq!(origin.host(), host);
    assert_eq!(origin.port(), port);
    assert_eq!(origin.is_tls(), scheme == Scheme::Https);
    assert_eq!(origin.to_string(), printed);

    assert_eq!(Origin::parse(printed).unwrap(), origin);
    assert_eq!(Origin::new(scheme, host, port).unwrap(), origin);
    let upper = host.to_ascii_uppercase();
    assert_eq!(Origin::new(scheme, &upper, port).unwrap(), origin);
    let request = Request::new(Method::GET, uri).unwrap();
    assert_eq!(request.head().origin(), Some(origin));
  }
}

#[test]
fn what_is_no_host_makes_no_origin() {
  for host in [
    "",
    "a b",
    "a/b",
    "a?b",
    "a#b",
    "u@h",
    "a:80",
    "[::1]",
    "::1]:80/[",
    "::g",
    "a%41",
    "h\r\n",
    "v1.x:y",
  ] {
    let error = Origin::new(Scheme::Https, host, 443).unwrap_err();
    assert_eq!(error.kind(), InvalidRequestKind::Authority, "{host:?}");
  }
  assert!(Origin::new(Scheme::Https, "h", 0).is_err());

  for authority in ["", ":80", "u@h", "h:0", "h:65536", "a%41", "[v1.x]", "a b"] {
    let origin = Origin::from_authority(Scheme::Http, authority);
    assert!(origin.is_none(), "{authority:?}");
  }
}
