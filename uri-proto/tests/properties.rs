//! Property-based tests for R1 parsers and validators (§7.2, §9.3).

use proptest::prelude::*;
use uri_proto::{Authority, Host, Uri, UriRef, validate};

fn is_borrowed_from(whole: &str, part: &str) -> bool {
  let base = whole.as_ptr().addr();
  let end = base + whole.len();
  let p = part.as_ptr().addr();
  p >= base && p + part.len() <= end
}

fn host_variant_tag(h: Host<'_>) -> u8 {
  match h {
    Host::RegName(_) => 0,
    Host::Ipv4(_) => 1,
    Host::Ipv6(_) => 2,
    Host::IpvFuture(_) => 3,
  }
}

fn check_authority_invariants(input: &str, auth: Authority<'_>) {
  assert_eq!(auth.to_string(), input);
  assert_eq!(auth.as_str(), input);
  assert!(is_borrowed_from(input, auth.as_str()));
  if let Some(u) = auth.userinfo() {
    assert!(is_borrowed_from(input, u));
  }
  assert!(is_borrowed_from(input, auth.host_str()));
  assert!(is_borrowed_from(input, auth.host().as_str()));
  if let Some(p) = auth.port_str() {
    assert!(is_borrowed_from(input, p));
  }

  let again = Authority::parse(auth.as_str()).expect("Authority round-trip");
  assert_eq!(again.as_str(), auth.as_str());
  assert_eq!(again.userinfo(), auth.userinfo());
  assert_eq!(again.host_str(), auth.host_str());
  assert_eq!(
    host_variant_tag(again.host()),
    host_variant_tag(auth.host())
  );
  assert_eq!(again.host().as_str(), auth.host().as_str());
  assert_eq!(again.port_str(), auth.port_str());
  assert_eq!(again.port(), auth.port());
}

fn check_uri_ref_invariants(input: &str, ur: UriRef<'_>) {
  assert_eq!(ur.to_string(), input);
  assert_eq!(ur.as_str(), input);
  assert!(is_borrowed_from(input, ur.as_str()));
  if let Some(s) = ur.scheme() {
    assert!(is_borrowed_from(input, s));
    assert!(!ur.is_relative());
    assert!(ur.as_uri().is_some());
  } else {
    assert!(ur.is_relative());
    assert!(ur.as_uri().is_none());
  }
  if let Some(a) = ur.authority() {
    assert!(is_borrowed_from(input, a.as_str()));
    check_authority_invariants(a.as_str(), a);
  }
  assert!(is_borrowed_from(input, ur.path()));
  if let Some(q) = ur.query() {
    assert!(is_borrowed_from(input, q));
  }
  if let Some(f) = ur.fragment() {
    assert!(is_borrowed_from(input, f));
  }

  let again = UriRef::parse(ur.as_str()).expect("UriRef round-trip");
  assert_eq!(again.as_str(), ur.as_str());
  assert_eq!(again.is_relative(), ur.is_relative());
  assert_eq!(again.scheme(), ur.scheme());
  assert_eq!(
    again.authority().map(|a| a.as_str()),
    ur.authority().map(|a| a.as_str())
  );
  assert_eq!(again.path(), ur.path());
  assert_eq!(again.query(), ur.query());
  assert_eq!(again.fragment(), ur.fragment());
}

fn check_uri_invariants(input: &str, u: Uri<'_>) {
  assert_eq!(u.to_string(), input);
  assert_eq!(u.as_str(), input);
  assert!(is_borrowed_from(input, u.scheme()));
  assert!(u.scheme_is(u.scheme()));
  if let Some(a) = u.authority() {
    assert!(is_borrowed_from(input, a.as_str()));
    check_authority_invariants(a.as_str(), a);
  }
  assert!(is_borrowed_from(input, u.path()));
  if let Some(q) = u.query() {
    assert!(is_borrowed_from(input, q));
  }
  if let Some(f) = u.fragment() {
    assert!(is_borrowed_from(input, f));
  }

  let again = Uri::parse(u.as_str()).expect("Uri round-trip");
  assert_eq!(again.as_str(), u.as_str());
  assert_eq!(again.scheme(), u.scheme());
  assert_eq!(
    again.authority().map(|a| (
      a.as_str(),
      a.userinfo(),
      host_variant_tag(a.host()),
      a.host().as_str(),
      a.host_str(),
      a.port_str(),
      a.port()
    )),
    u.authority().map(|a| (
      a.as_str(),
      a.userinfo(),
      host_variant_tag(a.host()),
      a.host().as_str(),
      a.host_str(),
      a.port_str(),
      a.port()
    ))
  );
  assert_eq!(again.path(), u.path());
  assert_eq!(again.query(), u.query());
  assert_eq!(again.fragment(), u.fragment());

  let ur: UriRef<'_> = u.into();
  check_uri_ref_invariants(input, ur);
}

fn pct_str_strategy(alphabet: &'static [u8], max_len: usize) -> impl Strategy<Value = String> {
  prop::collection::vec(
    prop_oneof![
      3 => prop::sample::select(alphabet).prop_map(|&b| String::from(char::from(b))),
      1 => (
        prop::sample::select(b"0123456789abcdefABCDEF".as_slice()),
        prop::sample::select(b"0123456789abcdefABCDEF".as_slice()),
      )
        .prop_map(|(&h1, &h2)| format!("%{}{}", char::from(h1), char::from(h2))),
    ],
    0..=max_len,
  )
  .prop_map(|parts| parts.concat())
}

fn host_strategy() -> impl Strategy<Value = String> {
  prop_oneof![
    pct_str_strategy(b"abc019-._~!$&'()*+,;=", 12),
    (0u8..=255, 0u8..=255, 0u8..=255, 0u8..=255)
      .prop_map(|(a, b, c, d)| format!("{a}.{b}.{c}.{d}")),
    Just("[::1]".to_string()),
    Just("[2001:db8::1]".to_string()),
    Just("[::ffff:192.0.2.128]".to_string()),
    Just("[v1.fe80::a]".to_string()),
    Just("".to_string()),
  ]
}

fn authority_strategy() -> impl Strategy<Value = String> {
  (
    prop::option::of(pct_str_strategy(b"abc019-._~:", 8)),
    host_strategy(),
    prop::option::of(prop_oneof![
      Just("".to_string()),
      (0u32..=70000).prop_map(|p| p.to_string()),
    ]),
  )
    .prop_map(|(user, host, port)| {
      let mut out = String::new();
      if let Some(u) = user {
        out.push_str(&u);
        out.push('@');
      }
      out.push_str(&host);
      if let Some(p) = port {
        out.push(':');
        out.push_str(&p);
      }
      out
    })
}

fn uri_like_strategy() -> impl Strategy<Value = String> {
  (
    prop::option::of("[a-zA-Z][a-zA-Z0-9+.-]{0,6}"),
    prop::option::of(authority_strategy()),
    pct_str_strategy(b"abc019-._~:@/", 16),
    prop::option::of(pct_str_strategy(b"abc019-._~:@/?=&", 12)),
    prop::option::of(pct_str_strategy(b"abc019-._~:@/?", 10)),
  )
    .prop_map(|(scheme, auth, path, query, frag)| {
      let mut out = String::new();
      if let Some(s) = scheme {
        out.push_str(&s);
        out.push(':');
      }
      if let Some(a) = auth {
        out.push_str("//");
        out.push_str(&a);
        if !path.is_empty() && !path.starts_with('/') {
          out.push('/');
        }
      }
      out.push_str(&path);
      if let Some(q) = query {
        out.push('?');
        out.push_str(&q);
      }
      if let Some(f) = frag {
        out.push('#');
        out.push_str(&f);
      }
      out
    })
}

proptest! {
  #![proptest_config(ProptestConfig {
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn arbitrary_strings_and_bytes_never_panic(bytes in any::<Vec<u8>>(), s in any::<String>()) {
    if let Ok(utf8) = core::str::from_utf8(&bytes) {
      let _ = Uri::parse(utf8);
      let _ = UriRef::parse(utf8);
      let _ = Authority::parse(utf8);
      let _ = validate::origin_form(utf8);
      let _ = validate::query(utf8);
      let _ = validate::host_port(utf8);
    }
    if let Ok(u) = Uri::parse(&s) {
      check_uri_invariants(&s, u);
    }
    if let Ok(ur) = UriRef::parse(&s) {
      check_uri_ref_invariants(&s, ur);
    }
    if let Ok(a) = Authority::parse(&s) {
      check_authority_invariants(&s, a);
    }
    let _ = validate::origin_form(&s);
    let _ = validate::query(&s);
    let _ = validate::host_port(&s);
  }

  #[test]
  fn generated_uris_round_trip_and_borrow_slices(s in uri_like_strategy()) {
    if let Ok(u) = Uri::parse(&s) {
      check_uri_invariants(&s, u);
    }
    if let Ok(ur) = UriRef::parse(&s) {
      check_uri_ref_invariants(&s, ur);
    }
  }

  #[test]
  fn generated_authorities_round_trip_and_borrow_slices(s in authority_strategy()) {
    if let Ok(a) = Authority::parse(&s) {
      check_authority_invariants(&s, a);
    }
    let _ = validate::host_port(&s);
  }
}
