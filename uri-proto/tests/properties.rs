//! Property-based tests for R1 parsers, validators, and R3 `pct` (§7.2, §9.3, §9.5).

use proptest::prelude::*;
use uri_proto::{Authority, BufferTooSmall, Host, Uri, UriRef, pct, validate};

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
      3 => prop::sample::select(alphabet).prop_map(|b| String::from(char::from(b))),
      1 => (
        prop::sample::select(b"0123456789abcdefABCDEF".as_slice()),
        prop::sample::select(b"0123456789abcdefABCDEF".as_slice()),
      )
        .prop_map(|(h1, h2)| format!("%{}{}", char::from(h1), char::from(h2))),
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

fn encode_set_strategy() -> impl Strategy<Value = pct::EncodeSet> {
  prop_oneof![
    Just(pct::EncodeSet::UNRESERVED),
    Just(pct::EncodeSet::PCHAR),
    Just(pct::EncodeSet::PATH),
    Just(pct::EncodeSet::USERINFO),
    Just(pct::EncodeSet::QUERY),
    (
      prop::sample::select(
        [
          pct::EncodeSet::UNRESERVED,
          pct::EncodeSet::PCHAR,
          pct::EncodeSet::PATH,
          pct::EncodeSet::USERINFO,
          pct::EncodeSet::QUERY,
        ]
        .as_slice()
      ),
      any::<u8>(),
    )
      .prop_map(|(set, b)| set.remove(b)),
  ]
}

fn pct_input_strategy() -> impl Strategy<Value = Vec<u8>> {
  prop::collection::vec(
    prop_oneof![
      3 => any::<u8>().prop_map(|b| vec![b]),
      2 => (
        prop::sample::select(b"0123456789abcdefABCDEFgGzZ% ".as_slice()),
        prop::sample::select(b"0123456789abcdefABCDEFgGzZ% ".as_slice()),
      )
        .prop_flat_map(|(a, b)| prop_oneof![
          Just(vec![b'%']),
          Just(vec![b'%', a]),
          Just(vec![b'%', a, b]),
        ]),
    ],
    0..=64,
  )
  .prop_map(|chunks| chunks.into_iter().flatten().collect())
}

fn is_upper_hex(b: u8) -> bool {
  matches!(b, b'0'..=b'9' | b'A'..=b'F')
}

fn assert_encoded_format(encoded: &[u8], set: pct::EncodeSet) {
  let mut i = 0;
  while i < encoded.len() {
    let b = encoded[i];
    if b == b'%' {
      assert!(i + 2 < encoded.len(), "truncated '%' in encoded output");
      assert!(is_upper_hex(encoded[i + 1]), "non-uppercase hex hi");
      assert!(is_upper_hex(encoded[i + 2]), "non-uppercase hex lo");
      i += 3;
    } else {
      assert!(set.contains(b), "unencoded byte {b:#04x} outside set");
      i += 1;
    }
  }
}

proptest! {
  #![proptest_config(ProptestConfig {
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn pct_encode_decode_round_trip_and_length_agreement(
    bytes in any::<Vec<u8>>(),
    set in encode_set_strategy(),
    short_len in 0usize..=256,
  ) {
    let need = pct::encoded_len(&bytes, set).expect("small test vector never overflows");
    let display = pct::encode(&bytes, set).to_string();
    assert_eq!(display.len(), need);
    assert_encoded_format(display.as_bytes(), set);

    let mut exact = vec![0xAAu8; need];
    assert_eq!(pct::encode_into(&bytes, set, &mut exact), Ok(need));
    assert_eq!(exact.as_slice(), display.as_bytes());

    if need > 0 {
      let cap = short_len % need;
      let mut short = vec![0x5Au8; cap];
      assert_eq!(
        pct::encode_into(&bytes, set, &mut short),
        Err(BufferTooSmall { need, have: cap })
      );
      assert!(short.iter().all(|&b| b == 0x5A));
    }

    assert_eq!(pct::decoded_len(display.as_bytes()), Ok(bytes.len()));
    let mut decoded_exact = vec![0xBBu8; bytes.len()];
    assert_eq!(
      pct::decode_into(display.as_bytes(), &mut decoded_exact),
      Ok(bytes.len())
    );
    assert_eq!(decoded_exact, bytes);

    let streamed: Vec<u8> = pct::decode(display.as_bytes()).map(|r| r.unwrap()).collect();
    assert_eq!(streamed, bytes);
  }

  #[test]
  fn pct_decode_arbitrary_bytes_agree_across_iter_len_and_into(
    bytes in pct_input_strategy(),
    short_len in 0usize..=256,
  ) {
    let mut streamed = Vec::new();
    let mut iter = pct::decode(&bytes);
    let mut iter_err = None;
    for item in &mut iter {
      match item {
        Ok(b) => streamed.push(b),
        Err(e) => {
          iter_err = Some(e);
          break;
        }
      }
    }
    // Fused after error or completion.
    assert_eq!(iter.next(), None);

    match (iter_err, pct::decoded_len(&bytes)) {
      (None, Ok(need)) => {
        assert_eq!(need, streamed.len());
        let mut out = vec![0xCCu8; need];
        assert_eq!(pct::decode_into(&bytes, &mut out), Ok(need));
        assert_eq!(out, streamed);

        if need > 0 {
          let cap = short_len % need;
          let mut short = vec![0x33u8; cap];
          assert_eq!(
            pct::decode_into(&bytes, &mut short),
            Err(pct::DecodeIntoError::BufferTooSmall(BufferTooSmall {
              need,
              have: cap,
            }))
          );
          assert!(short.iter().all(|&b| b == 0x33));
        }
      }
      (Some(e1), Err(e2)) => {
        assert_eq!(e1, e2);
        let mut short = vec![0x33u8; short_len % (bytes.len() + 1)];
        let expected = short.clone();
        assert_eq!(
          pct::decode_into(&bytes, &mut short),
          Err(pct::DecodeIntoError::Invalid(e1))
        );
        assert_eq!(short, expected);
      }
      (left, right) => panic!("iter/decoded_len mismatch: {left:?} vs {right:?}"),
    }
  }
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
proptest! {
  #![proptest_config(ProptestConfig {
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn pct_heap_helpers_agree_and_round_trip(
    bytes in any::<Vec<u8>>(),
    s in any::<String>(),
    set in encode_set_strategy(),
    raw in pct_input_strategy(),
  ) {
    use std::borrow::Cow;

    let cow = pct::encode_to_cow(&bytes, set);
    let display = pct::encode(&bytes, set).to_string();
    assert_eq!(cow.as_ref(), display.as_str());
    let all_literal = bytes.iter().all(|&b| set.contains(b));
    assert_eq!(matches!(cow, Cow::Borrowed(_)), all_literal);
    if all_literal {
      assert_eq!(cow.as_ptr(), bytes.as_ptr());
    }
    assert_eq!(pct::decode_to_vec(cow.as_bytes()).as_deref(), Ok(bytes.as_slice()));

    let encoded_str = pct::encode_to_cow(s.as_bytes(), set);
    let decoded_str = pct::decode_utf8(encoded_str.as_bytes()).expect("valid UTF-8 round trip");
    assert_eq!(decoded_str.as_ref(), s.as_str());
    if !encoded_str.contains('%') {
      assert!(matches!(decoded_str, Cow::Borrowed(_)));
    }

    match (pct::decode_to_vec(&raw), pct::decode_utf8(&raw)) {
      (Err(e1), Err(pct::DecodeUtf8Error::Invalid(e2))) => assert_eq!(e1, e2),
      (Ok(decoded), res) => match core::str::from_utf8(&decoded) {
        Ok(valid) => {
          let got = res.expect("decoded bytes are valid UTF-8");
          assert_eq!(got.as_ref(), valid);
          assert_eq!(matches!(got, Cow::Borrowed(_)), !raw.contains(&b'%'));
        }
        Err(utf8_err) => {
          assert_eq!(res, Err(pct::DecodeUtf8Error::NotUtf8(utf8_err)));
        }
      },
      (left, right) => panic!("decode_to_vec/decode_utf8 mismatch: {left:?} vs {right:?}"),
    }
  }
}
