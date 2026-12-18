//! Property-based tests for R1 parsers, validators, R2 endpoints/joins, and R3 `pct` (§7.2, §9.3, §9.5, §9.6).

use proptest::prelude::*;
use uri_proto::{
  Authority, BaseEndpoint, BufferTooSmall, DefaultPort, Endpoint, Host, NormalizeError,
  NormalizeMode, PortTooLarge, ResolveError, Uri, UriRef, pct, validate,
};

fn is_borrowed_from(whole: &str, part: &str) -> bool {
  let base = whole.as_ptr().addr();
  let end = base + whole.len();
  let p = part.as_ptr().addr();
  p >= base && p + part.len() <= end
}

fn recompose_authority(auth: Authority<'_>) -> String {
  let mut out = String::new();
  if let Some(u) = auth.userinfo() {
    out.push_str(u);
    out.push('@');
  }
  out.push_str(auth.host_str());
  if let Some(p) = auth.port_str() {
    out.push(':');
    out.push_str(p);
  }
  out
}

fn recompose_uri_ref(
  scheme: Option<&str>,
  authority: Option<Authority<'_>>,
  path: &str,
  query: Option<&str>,
  fragment: Option<&str>,
) -> String {
  let mut out = String::new();
  if let Some(s) = scheme {
    out.push_str(s);
    out.push(':');
  }
  if let Some(a) = authority {
    out.push_str("//");
    out.push_str(&recompose_authority(a));
  }
  out.push_str(path);
  if let Some(q) = query {
    out.push('?');
    out.push_str(q);
  }
  if let Some(f) = fragment {
    out.push('#');
    out.push_str(f);
  }
  out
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

  assert_eq!(
    recompose_authority(auth),
    input,
    "authority recomposition for {input:?}"
  );
  match auth.host() {
    Host::RegName(h) | Host::Ipv4(h) => assert_eq!(auth.host_str(), h),
    Host::Ipv6(h) | Host::IpvFuture(h) => assert_eq!(auth.host_str(), format!("[{h}]")),
  }
  match auth.port_str() {
    None | Some("") => assert_eq!(auth.port(), Ok(None)),
    Some(digits) => {
      assert!(digits.bytes().all(|b| b.is_ascii_digit()));
      match digits.parse::<u16>() {
        Ok(n) => assert_eq!(auth.port(), Ok(Some(n))),
        Err(_) => assert_eq!(auth.port(), Err(PortTooLarge)),
      }
    }
  }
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

  // RFC 3986 §5.3 component recomposition equals the input verbatim.
  let recomposed = recompose_uri_ref(
    ur.scheme(),
    ur.authority(),
    ur.path(),
    ur.query(),
    ur.fragment(),
  );
  assert_eq!(
    recomposed, input,
    "RFC 3986 §5.3 recomposition for UriRef {input:?}"
  );
  if let Some(u) = ur.as_uri() {
    assert_eq!(u.as_str(), input);
    assert_eq!(Some(u.scheme()), ur.scheme());
    assert_eq!(u.path(), ur.path());
    assert_eq!(u.query(), ur.query());
    assert_eq!(u.fragment(), ur.fragment());
  }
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

  // RFC 3986 §5.3 component recomposition equals the input verbatim.
  let recomposed = recompose_uri_ref(
    Some(u.scheme()),
    u.authority(),
    u.path(),
    u.query(),
    u.fragment(),
  );
  assert_eq!(
    recomposed, input,
    "RFC 3986 §5.3 recomposition for Uri {input:?}"
  );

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

fn endpoint_scheme_strategy() -> impl Strategy<Value = &'static str> {
  prop::sample::select(["http", "https", "ws", "wss", "HTTP", "Https", "Ws", "WSS"].as_slice())
}

fn endpoint_host_strategy() -> impl Strategy<Value = String> {
  prop_oneof![
    "[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}",
    (0u8..=255, 0u8..=255, 0u8..=255, 0u8..=255)
      .prop_map(|(a, b, c, d)| format!("{a}.{b}.{c}.{d}")),
    Just("[::1]".to_string()),
    Just("[2001:db8::1]".to_string()),
  ]
}

fn endpoint_port_strategy() -> impl Strategy<Value = Option<String>> {
  prop::option::of(prop_oneof![
    Just("".to_string()),
    (1u16..=65535).prop_map(|p| p.to_string()),
    (1u16..=65535).prop_map(|p| format!("0{p}")),
  ])
}

fn endpoint_path_strategy() -> impl Strategy<Value = String> {
  prop_oneof![
    Just("".to_string()),
    Just("/".to_string()),
    pct_str_strategy(b"abc019-._~:@/", 12).prop_map(|p| {
      if p.starts_with('/') {
        p
      } else {
        format!("/{p}")
      }
    }),
  ]
}

fn endpoint_strategy() -> impl Strategy<Value = String> {
  (
    endpoint_scheme_strategy(),
    endpoint_host_strategy(),
    endpoint_port_strategy(),
    endpoint_path_strategy(),
    prop::option::of(pct_str_strategy(b"abc019-._~:@/?=&", 10)),
  )
    .prop_map(|(scheme, host, port, path, query)| {
      let mut out = format!("{scheme}://{host}");
      if let Some(p) = port {
        out.push(':');
        out.push_str(&p);
      }
      out.push_str(&path);
      if let Some(q) = query {
        out.push('?');
        out.push_str(&q);
      }
      out
    })
}

fn base_endpoint_strategy() -> impl Strategy<Value = String> {
  (
    endpoint_scheme_strategy(),
    endpoint_host_strategy(),
    endpoint_port_strategy(),
    endpoint_path_strategy(),
  )
    .prop_map(|(scheme, host, port, path)| {
      let mut out = format!("{scheme}://{host}");
      if let Some(p) = port {
        out.push(':');
        out.push_str(&p);
      }
      out.push_str(&path);
      out
    })
}

fn join_rel_strategy() -> impl Strategy<Value = String> {
  (
    prop::bool::ANY,
    prop::collection::vec(pct_str_strategy(b"abc019-_~:@", 6), 0..=4),
    prop::option::of(pct_str_strategy(b"abc019-._~:@/?=&", 10)),
  )
    .prop_map(|(leading_slash, segs, query)| {
      let mut out = String::new();
      if leading_slash {
        out.push('/');
      }
      out.push_str(&segs.join("/"));
      if let Some(q) = query {
        out.push('?');
        out.push_str(&q);
      }
      out
    })
}

fn check_endpoint_properties(input: &str, ep: Endpoint<'_>) {
  assert_eq!(ep.as_str(), input);
  assert_eq!(ep.to_string(), input);
  assert!(ep.port() >= 1);
  assert_eq!(ep.host_for_dial(), ep.host().as_str());
  assert!(is_borrowed_from(input, ep.host_for_dial()));
  assert!(is_borrowed_from(input, ep.path()));
  assert!(is_borrowed_from(input, ep.path_and_query()));

  // F2 item 4 property 1: validate::host_port(endpoint.host_header(mode)) is Ok.
  for mode in [DefaultPort::Keep, DefaultPort::Omit] {
    let hdr = ep.host_header(mode);
    assert!(is_borrowed_from(input, hdr));
    assert!(
      validate::host_port(hdr).is_ok(),
      "host_header({mode:?}) failed host_port for {input:?}: {hdr:?}"
    );
  }

  // F2 item 4 property 2: validate::origin_form(request_target) is Ok.
  let target = ep.request_target();
  let rendered = target.to_string();
  assert_eq!(rendered.len(), target.rendered_len());
  assert!(
    validate::origin_form(&rendered).is_ok(),
    "request_target failed origin_form for {input:?}: {rendered:?}"
  );
  if let Some(s) = target.as_str() {
    assert_eq!(s, rendered);
    if s != "/" || input.ends_with('/') {
      // Static "/" when path is empty, otherwise borrowed from input.
      if !ep.path().is_empty() {
        assert!(is_borrowed_from(input, s));
      }
    }
  }
  let mut buf = vec![0xAAu8; rendered.len()];
  assert_eq!(target.write_into(&mut buf), Ok(rendered.len()));
  assert_eq!(buf.as_slice(), rendered.as_bytes());
}

fn check_join_properties(base: &BaseEndpoint<'_>, rel: &str, joined: uri_proto::Joined<'_>) {
  let abs = joined.to_string();
  assert_eq!(abs.len(), joined.rendered_len());
  let mut abs_buf = vec![0x55u8; abs.len()];
  assert_eq!(joined.write_into(&mut abs_buf), Ok(abs.len()));
  assert_eq!(abs_buf.as_slice(), abs.as_bytes());

  let target = joined.target();
  let target_str = target.to_string();
  assert_eq!(target_str.len(), target.rendered_len());
  assert!(
    validate::origin_form(&target_str).is_ok(),
    "joined target failed origin_form for {:?} + {rel:?}: {target_str:?}",
    base.as_str()
  );
  let mut rt_buf = vec![0x66u8; target_str.len()];
  assert_eq!(target.write_into(&mut rt_buf), Ok(target_str.len()));
  assert_eq!(rt_buf.as_slice(), target_str.as_bytes());

  // F2 item 4 property 3: re-parses to the same authority and the same target,
  // with the base prefix kept.
  let reparsed = Endpoint::parse(&abs).expect("joined URI re-parses as Endpoint");
  assert_eq!(reparsed.scheme(), base.endpoint().scheme());
  assert_eq!(reparsed.port(), base.endpoint().port());
  assert_eq!(reparsed.host_for_dial(), base.endpoint().host_for_dial());
  assert_eq!(
    reparsed.host_header(DefaultPort::Keep),
    base.endpoint().host_header(DefaultPort::Keep)
  );
  assert_eq!(
    reparsed.host_header(DefaultPort::Omit),
    base.endpoint().host_header(DefaultPort::Omit)
  );
  assert_eq!(
    reparsed.uri().authority().unwrap().as_str(),
    base.endpoint().uri().authority().unwrap().as_str()
  );
  assert_eq!(reparsed.request_target().to_string(), target_str);

  let base_prefix = base.endpoint().path();
  if base_prefix.is_empty() {
    assert!(reparsed.path().starts_with('/'));
  } else {
    assert!(
      reparsed.path().starts_with(base_prefix),
      "base prefix {base_prefix:?} dropped in {:?}",
      reparsed.path()
    );
  }
}

proptest! {
  #![proptest_config(ProptestConfig {
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn r2_endpoint_host_header_and_request_target_properties(s in endpoint_strategy()) {
    let ep = Endpoint::parse(&s).expect("generated endpoint is valid");
    check_endpoint_properties(&s, ep);
  }

  // NOTE: arbitrary `String` inputs practically never parse as an `Endpoint`
  // or `BaseEndpoint`, so this arm only exercises panic-freedom; the structured
  // tests (`r2_endpoint_host_header_and_request_target_properties` and
  // `r2_join_reparses_to_same_authority_and_target_with_base_prefix_kept`)
  // carry the `Ok` properties.
  #[test]
  fn r2_arbitrary_inputs_never_panic_and_valid_endpoints_hold_properties(
    bytes in any::<Vec<u8>>(),
    s in any::<String>(),
    rel in any::<String>(),
  ) {
    if let Ok(utf8) = core::str::from_utf8(&bytes) {
      let _ = Endpoint::parse(utf8);
      let _ = BaseEndpoint::parse(utf8);
    }
    if let Ok(ep) = Endpoint::parse(&s) {
      check_endpoint_properties(&s, ep);
    }
    if let Ok(base) = BaseEndpoint::parse(&s)
      && let Ok(joined) = base.join(&rel)
    {
      check_join_properties(&base, &rel, joined);
    }
  }

  #[test]
  fn r2_join_reparses_to_same_authority_and_target_with_base_prefix_kept(
    base_str in base_endpoint_strategy(),
    rel in prop_oneof![join_rel_strategy(), pct_str_strategy(b"abc019-._~:@/?=&", 16)],
  ) {
    let base = BaseEndpoint::parse(&base_str).expect("generated base endpoint is valid");
    if let Ok(joined) = base.join(&rel) {
      check_join_properties(&base, &rel, joined);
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
  fn r2_request_target_to_cow_agrees_with_display_and_as_str(
    s in endpoint_strategy(),
    base_str in base_endpoint_strategy(),
    rel in join_rel_strategy(),
  ) {
    use std::borrow::Cow;

    let ep = Endpoint::parse(&s).unwrap();
    let rt = ep.request_target();
    let cow = rt.to_cow();
    assert_eq!(cow.as_ref(), rt.to_string().as_str());
    assert_eq!(matches!(cow, Cow::Borrowed(_)), rt.as_str().is_some());

    let base = BaseEndpoint::parse(&base_str).unwrap();
    if let Ok(joined) = base.join(&rel) {
      let jrt = joined.target();
      let jcow = jrt.to_cow();
      assert_eq!(jcow.as_ref(), jrt.to_string().as_str());
      assert_eq!(matches!(jcow, Cow::Borrowed(_)), jrt.as_str().is_some());
    }
  }
}

fn rfc_remove_dot_segments(path: &str) -> String {
  let mut inp = String::from(path);
  let mut out = String::new();
  while !inp.is_empty() {
    if let Some(rest) = inp.strip_prefix("../") {
      inp = String::from(rest);
    } else if let Some(rest) = inp.strip_prefix("./") {
      inp = String::from(rest);
    } else if let Some(rest) = inp.strip_prefix("/./") {
      inp = format!("/{rest}");
    } else if inp == "/." {
      inp = String::from("/");
    } else if let Some(rest) = inp.strip_prefix("/../") {
      inp = format!("/{rest}");
      match out.rfind('/') {
        Some(k) => out.truncate(k),
        None => out.clear(),
      }
    } else if inp == "/.." {
      inp = String::from("/");
      match out.rfind('/') {
        Some(k) => out.truncate(k),
        None => out.clear(),
      }
    } else if inp == "." || inp == ".." {
      inp.clear();
    } else {
      let start = usize::from(inp.starts_with('/'));
      let k = inp[start..].find('/').map_or(inp.len(), |off| start + off);
      out.push_str(&inp[..k]);
      inp.drain(..k);
    }
  }
  out
}

fn rfc_merge(base_has_auth: bool, base_path: &str, r_path: &str) -> String {
  if base_has_auth && base_path.is_empty() {
    format!("/{r_path}")
  } else if let Some(k) = base_path.rfind('/') {
    format!("{}{r_path}", &base_path[..=k])
  } else {
    String::from(r_path)
  }
}

fn model_resolve(base: Uri<'_>, r: UriRef<'_>) -> Result<String, ResolveError> {
  let b_auth = base.authority().map(|a| a.as_str());
  let (t_scheme, t_auth, t_path, t_query) = if let Some(rs) = r.scheme() {
    (
      rs,
      r.authority().map(|a| a.as_str()),
      rfc_remove_dot_segments(r.path()),
      r.query(),
    )
  } else if let Some(ra) = r.authority() {
    (
      base.scheme(),
      Some(ra.as_str()),
      rfc_remove_dot_segments(r.path()),
      r.query(),
    )
  } else {
    let rp = r.path();
    let (tp, tq) = if rp.is_empty() {
      (
        String::from(base.path()),
        r.query().or_else(|| base.query()),
      )
    } else if rp.starts_with('/') {
      (rfc_remove_dot_segments(rp), r.query())
    } else {
      let merged = rfc_merge(b_auth.is_some(), base.path(), rp);
      (rfc_remove_dot_segments(&merged), r.query())
    };
    (base.scheme(), b_auth, tp, tq)
  };
  let t_frag = r.fragment();

  if t_auth.is_none() && t_path.starts_with("//") {
    return Err(ResolveError::AuthoritylessDoubleSlash);
  }

  let mut out = String::new();
  out.push_str(t_scheme);
  out.push(':');
  if let Some(a) = t_auth {
    out.push_str("//");
    out.push_str(a);
  }
  out.push_str(&t_path);
  if let Some(q) = t_query {
    out.push('?');
    out.push_str(q);
  }
  if let Some(f) = t_frag {
    out.push('#');
    out.push_str(f);
  }
  Ok(out)
}

fn dot_path_strategy(leading_slash: bool) -> impl Strategy<Value = String> {
  (
    Just(leading_slash),
    prop::collection::vec(
      prop_oneof![
        2 => Just(".".to_string()),
        2 => Just("..".to_string()),
        1 => Just("".to_string()),
        2 => Just("a".to_string()),
        1 => Just("%2e".to_string()),
        1 => Just("g;x".to_string()),
      ],
      0..=5,
    ),
  )
    .prop_map(|(lead, segs)| {
      let mut out = String::new();
      if lead {
        out.push('/');
      }
      out.push_str(&segs.join("/"));
      out
    })
}

fn resolve_base_strategy() -> impl Strategy<Value = String> {
  prop_oneof![
    (
      prop::sample::select(["http", "https", "s", "HTTP"].as_slice()),
      prop::option::of(authority_strategy()),
      prop_oneof![dot_path_strategy(true), dot_path_strategy(false)],
      prop::option::of(pct_str_strategy(b"abc019/?=", 6)),
      prop::option::of(pct_str_strategy(b"abc019/?", 4)),
    )
      .prop_map(|(scheme, auth, path, query, frag)| {
        let mut out = format!("{scheme}:");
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
      }),
    uri_like_strategy(),
  ]
}

fn resolve_ref_strategy() -> impl Strategy<Value = String> {
  prop_oneof![
    (
      prop::option::of(prop::sample::select(["http", "x", "s"].as_slice())),
      prop::option::of(authority_strategy()),
      prop_oneof![dot_path_strategy(true), dot_path_strategy(false)],
      prop::option::of(pct_str_strategy(b"abc019/?=", 6)),
      prop::option::of(pct_str_strategy(b"abc019/?", 4)),
    )
      .prop_map(|(scheme, auth, path, query, frag)| {
        let mut out = String::new();
        if let Some(s) = scheme {
          out.push_str(s);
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
      }),
    uri_like_strategy(),
  ]
}

proptest! {
  #![proptest_config(ProptestConfig {
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn r5_resolve_into_matches_rfc_model_and_preserves_uri_invariants(
    base_str in resolve_base_strategy(),
    ref_str in resolve_ref_strategy(),
  ) {
    let Ok(base) = Uri::parse(&base_str) else {
      return Ok(());
    };
    let Ok(ref_) = UriRef::parse(&ref_str) else {
      return Ok(());
    };

    let want = model_resolve(base, ref_);
    let max_len = base.resolved_max_len(ref_);

    for fill in [0x00u8, b'/'] {
      let mut out = vec![fill; max_len];
      match (base.resolve_into(ref_, &mut out), &want) {
        (Ok(u), Ok(want_str)) => {
          prop_assert_eq!(u.as_str(), want_str.as_str());
          prop_assert!(u.as_str().len() <= max_len);
          check_uri_invariants(u.as_str(), u);

          let reparsed = Uri::parse(u.as_str()).expect("resolved URI re-parses");
          prop_assert_eq!(u.scheme(), reparsed.scheme());
          prop_assert_eq!(u.path(), reparsed.path());
          prop_assert_eq!(u.query(), reparsed.query());
          prop_assert_eq!(u.fragment(), reparsed.fragment());
          match (u.authority(), reparsed.authority()) {
            (Some(a), Some(b)) => {
              prop_assert_eq!(a.userinfo(), b.userinfo());
              prop_assert_eq!(a.host_str(), b.host_str());
              prop_assert_eq!(a.port_str(), b.port_str());
              prop_assert_eq!(a.port(), b.port());
              let same_variant = matches!(
                (a.host(), b.host()),
                (Host::RegName(x), Host::RegName(y))
                  | (Host::Ipv4(x), Host::Ipv4(y))
                  | (Host::Ipv6(x), Host::Ipv6(y))
                  | (Host::IpvFuture(x), Host::IpvFuture(y)) if x == y
              );
              prop_assert!(same_variant);
            }
            (None, None) => {}
            _ => panic!("authority presence mismatch on {:?}", u.as_str()),
          }
        }
        (Err(e), Err(want_err)) => {
          prop_assert_eq!(e, *want_err);
          prop_assert!(out.iter().all(|&b| b == fill));
        }
        (left, right) => panic!("mismatch on {base_str:?} + {ref_str:?}: {left:?} vs {right:?}"),
      }
    }

    if want.is_ok() && max_len > 0 {
      let mut short = vec![0x5Au8; max_len - 1];
      let err = base.resolve_into(ref_, &mut short).unwrap_err();
      prop_assert_eq!(
        err,
        ResolveError::BufferTooSmall(BufferTooSmall {
          need: max_len,
          have: max_len - 1,
        })
      );
      prop_assert!(short.iter().all(|&b| b == 0x5A));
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
  fn r5_resolve_to_string_agrees_with_resolve_into(
    base_str in resolve_base_strategy(),
    ref_str in resolve_ref_strategy(),
  ) {
    let Ok(base) = Uri::parse(&base_str) else {
      return Ok(());
    };
    let Ok(ref_) = UriRef::parse(&ref_str) else {
      return Ok(());
    };
    let max_len = base.resolved_max_len(ref_);
    let mut out = vec![0u8; max_len];
    let into_res = base.resolve_into(ref_, &mut out).map(|u| u.as_str().to_string());
    let str_res = base.resolve_to_string(ref_);
    prop_assert_eq!(str_res, into_res);
  }
}

fn model_pct_norm(s: &str, lower_literals: bool) -> String {
  let bytes = s.as_bytes();
  let mut out = String::with_capacity(s.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] == b'%' && i + 2 < bytes.len() {
      let hex = &s[i + 1..i + 3];
      if let Ok(b) = u8::from_str_radix(hex, 16) {
        let is_unreserved = b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
          let ch = char::from(b);
          out.push(if lower_literals {
            ch.to_ascii_lowercase()
          } else {
            ch
          });
        } else {
          out.push('%');
          out.push_str(&hex.to_ascii_uppercase());
        }
        i += 3;
        continue;
      }
    }
    let ch = char::from(bytes[i]);
    out.push(if lower_literals {
      ch.to_ascii_lowercase()
    } else {
      ch
    });
    i += 1;
  }
  out
}

fn model_scheme_default_port(scheme_lower: &str) -> Option<u16> {
  match scheme_lower {
    "http" | "ws" => Some(80),
    "https" | "wss" => Some(443),
    _ => None,
  }
}

type NormAuthTuple = (Option<String>, String, Option<String>);
type NormTuple = (
  String,
  Option<NormAuthTuple>,
  String,
  Option<String>,
  Option<String>,
);

fn model_normalize_components(u: Uri<'_>, mode: NormalizeMode) -> NormTuple {
  let sc = u.scheme().to_ascii_lowercase();
  let au = u.authority().map(|a| {
    let ui = a.userinfo().map(|x| model_pct_norm(x, false));
    let h = model_pct_norm(a.host_str(), true);
    let p = match (mode, a.port_str()) {
      (NormalizeMode::Scheme, Some("")) => None,
      (NormalizeMode::Scheme, Some(digits))
        if model_scheme_default_port(&sc)
          .is_some_and(|def| digits.parse::<u16>().ok() == Some(def)) =>
      {
        None
      }
      (_, p) => p.map(String::from),
    };
    (ui, h, p)
  });
  let mut pa = rfc_remove_dot_segments(&model_pct_norm(u.path(), false));
  if mode == NormalizeMode::Scheme && au.is_some() && pa.is_empty() {
    pa = String::from("/");
  }
  let qu = u.query().map(|q| model_pct_norm(q, false));
  let fr = u.fragment().map(|f| model_pct_norm(f, false));
  (sc, au, pa, qu, fr)
}

fn model_normalize(u: Uri<'_>, mode: NormalizeMode) -> Result<String, NormalizeError> {
  let (sc, au, pa, qu, fr) = model_normalize_components(u, mode);
  if au.is_none() && pa.starts_with("//") {
    return Err(NormalizeError::AuthoritylessDoubleSlash);
  }
  let mut out = String::new();
  out.push_str(&sc);
  out.push(':');
  if let Some((ui, h, p)) = au {
    out.push_str("//");
    if let Some(u) = ui {
      out.push_str(&u);
      out.push('@');
    }
    out.push_str(&h);
    if let Some(port) = p {
      out.push(':');
      out.push_str(&port);
    }
  }
  out.push_str(&pa);
  if let Some(q) = qu {
    out.push('?');
    out.push_str(&q);
  }
  if let Some(f) = fr {
    out.push('#');
    out.push_str(&f);
  }
  Ok(out)
}

fn model_eq_normalized(a: Uri<'_>, b: Uri<'_>, mode: NormalizeMode) -> bool {
  model_normalize_components(a, mode) == model_normalize_components(b, mode)
}

fn normalize_host_strategy() -> impl Strategy<Value = String> {
  prop_oneof![
    pct_str_strategy(b"abcABC019-._~!$&'()*+,;=", 10),
    Just("%31.2.3.4".to_string()),
    Just("%31%32%37%2e%30%2e%30%2e%31".to_string()),
    Just("1.2.3.%34%2e".to_string()),
    Just("[::FFFF:1.2.3.4]".to_string()),
    Just("[::1]".to_string()),
    Just("[V1.AbC]".to_string()),
    Just("".to_string()),
  ]
}

fn normalize_auth_strategy() -> impl Strategy<Value = String> {
  (
    prop::option::of(pct_str_strategy(b"abcABC019-._~:", 6)),
    normalize_host_strategy(),
    prop::option::of(prop_oneof![
      Just("".to_string()),
      Just("80".to_string()),
      Just("0080".to_string()),
      Just("443".to_string()),
      Just("0443".to_string()),
      Just("08080".to_string()),
      Just("99999999999999999999".to_string()),
      (0u32..=65535).prop_map(|p| p.to_string()),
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

fn normalize_uri_strategy() -> impl Strategy<Value = String> {
  prop_oneof![
    (
      prop::sample::select(["http", "HTTP", "https", "ws", "Ws", "wss", "foo", "s"].as_slice()),
      prop::option::of(normalize_auth_strategy()),
      prop_oneof![dot_path_strategy(true), dot_path_strategy(false)],
      prop::option::of(pct_str_strategy(b"abcABC019-._~/?=", 8)),
      prop::option::of(pct_str_strategy(b"abcABC019-._~/?", 6)),
    )
      .prop_map(|(scheme, auth, path, query, frag)| {
        let mut out = format!("{scheme}:");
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
      }),
    uri_like_strategy(),
  ]
}

fn assert_reparsed_uri_matches(u: Uri<'_>) {
  let reparsed = Uri::parse(u.as_str()).expect("normalised URI re-parses");
  assert_eq!(u.scheme(), reparsed.scheme());
  assert_eq!(u.path(), reparsed.path());
  assert_eq!(u.query(), reparsed.query());
  assert_eq!(u.fragment(), reparsed.fragment());
  match (u.authority(), reparsed.authority()) {
    (Some(a), Some(b)) => {
      assert_eq!(a.as_str(), b.as_str());
      assert_eq!(a.userinfo(), b.userinfo());
      assert_eq!(a.host_str(), b.host_str());
      assert_eq!(a.port_str(), b.port_str());
      assert_eq!(a.port(), b.port());
      let same_variant = matches!(
        (a.host(), b.host()),
        (Host::RegName(x), Host::RegName(y))
          | (Host::Ipv4(x), Host::Ipv4(y))
          | (Host::Ipv6(x), Host::Ipv6(y))
          | (Host::IpvFuture(x), Host::IpvFuture(y)) if x == y
      );
      assert!(same_variant, "host variant mismatch on {:?}", u.as_str());
    }
    (None, None) => {}
    _ => panic!("authority presence mismatch on {:?}", u.as_str()),
  }
}

fn normalize_variant_pair_strategy() -> impl Strategy<Value = (String, String)> {
  (
    prop::sample::select(["http", "HTTP", "https", "ws", "wss", "foo", "s"].as_slice()),
    prop::option::of(prop::sample::select(
      [
        "",
        "h",
        "H",
        "h:",
        "h:80",
        "h:0080",
        "h:443",
        "h:08080",
        "U%7e@H%41:80",
      ]
      .as_slice(),
    )),
    prop::sample::select(
      [
        ("", ""),
        ("/", "/"),
        ("/a/b/../c", "/a/c"),
        ("/a/%2e%2E/b", "/a/b"),
        ("/%7e", "/~"),
        ("a/../b", "/b"),
        ("a/%2e%2e//b", "/.//b"),
      ]
      .as_slice(),
    ),
    prop::option::of(prop::sample::select(["", "q%7e", "q~"].as_slice())),
    prop::option::of(prop::sample::select(["", "f%41", "fA"].as_slice())),
    prop::bool::ANY,
  )
    .prop_map(|(sch, auth, (pa, pb), q, f, swap)| {
      let build = |s: &str, a: Option<&str>, p: &str, q: Option<&str>, f: Option<&str>| {
        let mut out = format!("{s}:");
        if let Some(au) = a {
          out.push_str("//");
          out.push_str(au);
          if !p.is_empty() && !p.starts_with('/') {
            out.push('/');
          }
        }
        out.push_str(p);
        if let Some(qv) = q {
          out.push('?');
          out.push_str(qv);
        }
        if let Some(fv) = f {
          out.push('#');
          out.push_str(fv);
        }
        out
      };
      let u1 = build(sch, auth, pa, q, f);
      let alt_sch = sch.to_ascii_lowercase();
      let alt_auth = auth.map(|au| match au {
        "h:0080" | "h:" => "H:80",
        "H" => "h",
        "U%7e@H%41:80" => "U~@ha:080",
        other => other,
      });
      let alt_q = q.map(|qv| if qv == "q%7e" { "q~" } else { qv });
      let alt_f = f.map(|fv| if fv == "f%41" { "fA" } else { fv });
      let u2 = build(&alt_sch, alt_auth, pb, alt_q, alt_f);
      if swap { (u2, u1) } else { (u1, u2) }
    })
}

proptest! {
  #![proptest_config(ProptestConfig {
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn r5_normalize_into_matches_rfc_model_and_is_idempotent(
    s in normalize_uri_strategy(),
  ) {
    let Ok(u) = Uri::parse(&s) else {
      return Ok(());
    };

    for mode in [NormalizeMode::Syntax, NormalizeMode::Scheme] {
      let want = model_normalize(u, mode);
      let max_len = u.normalized_max_len(mode);

      for fill in [0x00u8, b'/'] {
        let mut out = vec![fill; max_len];
        match (u.normalize_into(mode, &mut out), &want) {
          (Ok(norm), Ok(want_str)) => {
            prop_assert_eq!(norm.as_str(), want_str.as_str());
            prop_assert!(norm.as_str().len() <= max_len);
            check_uri_invariants(norm.as_str(), norm);
            assert_reparsed_uri_matches(norm);

            // Idempotence and self-equivalence under eq_normalized.
            let norm_max = norm.normalized_max_len(mode);
            let mut out2 = vec![0xAAu8; norm_max];
            let norm2 = norm.normalize_into(mode, &mut out2).unwrap();
            prop_assert_eq!(norm2.as_str(), norm.as_str());
            prop_assert!(u.eq_normalized(&norm, mode));
            prop_assert!(norm.eq_normalized(&u, mode));
          }
          (Err(e), Err(want_err)) => {
            prop_assert_eq!(e, *want_err);
            prop_assert!(out.iter().all(|&b| b == fill));
          }
          (left, right) => panic!("mismatch on {mode:?} {s:?}: {left:?} vs {right:?}"),
        }
      }

      if want.is_ok() && max_len > 0 {
        let mut short = vec![0x5Au8; max_len - 1];
        let err = u.normalize_into(mode, &mut short).unwrap_err();
        prop_assert_eq!(
          err,
          NormalizeError::BufferTooSmall(BufferTooSmall {
            need: max_len,
            have: max_len - 1,
          })
        );
        prop_assert!(short.iter().all(|&b| b == 0x5A));
      }
    }
  }

  #[test]
  fn r5_eq_normalized_matches_rfc_tuple_model(
    (sa, sb) in prop_oneof![
      normalize_variant_pair_strategy(),
      (normalize_uri_strategy(), normalize_uri_strategy()),
    ],
  ) {
    let Ok(ua) = Uri::parse(&sa) else {
      return Ok(());
    };
    let Ok(ub) = Uri::parse(&sb) else {
      return Ok(());
    };
    for mode in [NormalizeMode::Syntax, NormalizeMode::Scheme] {
      let want = model_eq_normalized(ua, ub, mode);
      prop_assert_eq!(ua.eq_normalized(&ub, mode), want, "{:?} {:?} vs {:?}", mode, sa, sb);
      prop_assert_eq!(ub.eq_normalized(&ua, mode), want, "{:?} {:?} vs {:?}", mode, sb, sa);
    }
  }

  #[test]
  fn r5_endpoint_normalize_into_matches_uri_scheme_mode(s in endpoint_strategy()) {
    let ep = Endpoint::parse(&s).expect("generated endpoint is valid");
    let max_len = ep.normalized_max_len();
    prop_assert_eq!(max_len, ep.uri().normalized_max_len(NormalizeMode::Scheme));

    let mut uri_buf = vec![0u8; max_len];
    let want_uri = ep.uri().normalize_into(NormalizeMode::Scheme, &mut uri_buf).unwrap();

    for fill in [0x00u8, b'/'] {
      let mut out = vec![fill; max_len];
      let norm = ep.normalize_into(&mut out).unwrap();
      prop_assert_eq!(norm.as_str(), want_uri.as_str());
      prop_assert_eq!(norm.scheme(), ep.scheme());
      prop_assert_eq!(norm.port(), ep.port());
      check_endpoint_properties(norm.as_str(), norm);
    }

    if max_len > 0 {
      let mut short = vec![0x5Au8; max_len - 1];
      let err = ep.normalize_into(&mut short).unwrap_err();
      prop_assert_eq!(
        err,
        BufferTooSmall {
          need: max_len,
          have: max_len - 1,
        }
      );
      prop_assert!(short.iter().all(|&b| b == 0x5A));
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
  fn r5_normalize_to_string_agrees_with_normalize_into(s in normalize_uri_strategy()) {
    let Ok(u) = Uri::parse(&s) else {
      return Ok(());
    };
    for mode in [NormalizeMode::Syntax, NormalizeMode::Scheme] {
      let max_len = u.normalized_max_len(mode);
      let mut out = vec![0u8; max_len];
      let into_res = u.normalize_into(mode, &mut out).map(|nu| nu.as_str().to_string());
      let str_res = u.normalize_to_string(mode);
      prop_assert_eq!(str_res, into_res);
    }
  }
}
