//! Property-based tests for RFC 3987 IRI parsing, validation, and zero-reparse
//! `From<uri_proto::*>` conversions.

use iri_proto::{
  Iri, IriAuthority, IriHost, IriRef, NormalizeError, NormalizeMode, PortTooLarge, ResolveError,
  pct, uri, validate,
};
use proptest::prelude::*;

fn is_borrowed_from(whole: &str, part: &str) -> bool {
  let base = whole.as_ptr().addr();
  let end = base + whole.len();
  let p = part.as_ptr().addr();
  p >= base && p + part.len() <= end
}

fn recompose_authority(auth: IriAuthority<'_>) -> String {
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

fn recompose_iri_ref(ir: IriRef<'_>) -> String {
  let mut out = String::new();
  if let Some(s) = ir.scheme() {
    out.push_str(s);
    out.push(':');
  }
  if let Some(a) = ir.authority() {
    out.push_str("//");
    out.push_str(&recompose_authority(a));
  }
  out.push_str(ir.path());
  if let Some(q) = ir.query() {
    out.push('?');
    out.push_str(q);
  }
  if let Some(f) = ir.fragment() {
    out.push('#');
    out.push_str(f);
  }
  out
}

fn check_authority_invariants(input: &str, auth: IriAuthority<'_>) {
  assert_eq!(auth.as_str(), input);
  assert_eq!(auth.to_string(), input);
  assert_eq!(auth.is_ascii(), input.is_ascii());
  assert!(is_borrowed_from(input, auth.as_str()));
  if let Some(u) = auth.userinfo() {
    assert!(is_borrowed_from(input, u));
    assert_eq!(validate::iuserinfo(u), Ok(()));
  }
  assert!(is_borrowed_from(input, auth.host_str()));
  assert!(is_borrowed_from(input, auth.host().as_str()));
  assert_eq!(recompose_authority(auth), input);
  match auth.host() {
    IriHost::RegName(h) => {
      assert_eq!(auth.host_str(), h);
      assert_eq!(auth.host().to_string(), h);
      assert_eq!(validate::ireg_name(h), Ok(()));
    }
    IriHost::Ipv4(h) => {
      assert_eq!(auth.host_str(), h);
      assert_eq!(auth.host().to_string(), h);
      assert!(auth.host().is_ascii());
    }
    IriHost::Ipv6(h) | IriHost::IpvFuture(h) => {
      assert_eq!(auth.host_str(), format!("[{h}]"));
      assert_eq!(auth.host().to_string(), format!("[{h}]"));
      assert!(auth.host().is_ascii());
    }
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

fn check_iri_ref_invariants(input: &str, ir: IriRef<'_>) {
  assert_eq!(ir.as_str(), input);
  assert_eq!(ir.to_string(), input);
  assert_eq!(ir.is_ascii(), input.is_ascii());
  assert_eq!(recompose_iri_ref(ir), input);
  assert!(is_borrowed_from(input, ir.as_str()));
  assert!(is_borrowed_from(input, ir.path()));
  assert_eq!(validate::ipath(ir.path()), Ok(()));
  if let Some(s) = ir.scheme() {
    assert!(!ir.is_relative());
    assert!(ir.as_iri().is_some());
    assert!(Iri::try_from(ir).is_ok());
    assert!(is_borrowed_from(input, s));
    assert!(s.is_ascii());
  } else {
    assert!(ir.is_relative());
    assert!(ir.as_iri().is_none());
    assert!(Iri::try_from(ir).is_err());
    assert_eq!(validate::irelative_ref(input), Ok(()));
  }
  if let Some(a) = ir.authority() {
    assert!(is_borrowed_from(input, a.as_str()));
    check_authority_invariants(a.as_str(), a);
  }
  if let Some(q) = ir.query() {
    assert!(is_borrowed_from(input, q));
    assert_eq!(validate::iquery(q), Ok(()));
  }
  if let Some(f) = ir.fragment() {
    assert!(is_borrowed_from(input, f));
    assert_eq!(validate::ifragment(f), Ok(()));
  } else if !ir.is_relative() {
    assert_eq!(validate::absolute_iri(input), Ok(()));
  }
}

fn arb_scheme() -> impl Strategy<Value = String> {
  prop_oneof![
    Just("http".to_string()),
    Just("https".to_string()),
    Just("urn".to_string()),
    Just("s+1-2.3".to_string()),
  ]
}

fn arb_ucs_atom() -> impl Strategy<Value = &'static str> {
  prop_oneof![
    Just("a"),
    Just("Z"),
    Just("0"),
    Just("-"),
    Just("_"),
    Just("~"),
    Just("!"),
    Just("é"),
    Just("ü"),
    Just("東京"),
    Just("αβ"),
    Just("\u{10300}"),
    Just("\u{202E}"),
    Just("%20"),
    Just("%C3%A9"),
  ]
}

fn arb_host() -> impl Strategy<Value = String> {
  prop_oneof![
    Just("example.com".to_string()),
    Just("résumé.example.org".to_string()),
    Just("東京.jp".to_string()),
    Just("192.0.2.1".to_string()),
    Just("[::1]".to_string()),
    Just("[2001:db8::1]".to_string()),
    Just("[v1.a:b]".to_string()),
    Just("".to_string()),
  ]
}

fn arb_valid_iri() -> impl Strategy<Value = String> {
  (
    arb_scheme(),
    proptest::option::of(proptest::collection::vec(arb_ucs_atom(), 0..3)),
    proptest::option::of(arb_host()),
    proptest::option::of(prop_oneof![
      Just("".to_string()),
      Just("80".to_string()),
      Just("65535".to_string()),
      Just("99999".to_string()),
    ]),
    proptest::collection::vec(arb_ucs_atom(), 0..4),
    proptest::option::of(proptest::collection::vec(
      prop_oneof![
        arb_ucs_atom(),
        Just("\u{E000}"),
        Just("\u{10FFFD}"),
        Just("?")
      ],
      0..4,
    )),
    proptest::option::of(proptest::collection::vec(
      prop_oneof![arb_ucs_atom(), Just("?"), Just("/")],
      0..3,
    )),
  )
    .prop_map(|(scheme, user, host, port, segs, query, frag)| {
      let mut s = format!("{scheme}:");
      if let Some(h) = host {
        s.push_str("//");
        if let Some(u) = user {
          for piece in u {
            s.push_str(piece);
          }
          s.push('@');
        }
        s.push_str(&h);
        if let Some(p) = port {
          s.push(':');
          s.push_str(&p);
        }
        for seg in segs {
          s.push('/');
          s.push_str(seg);
        }
      } else {
        for (idx, seg) in segs.iter().enumerate() {
          if idx > 0 {
            s.push('/');
          }
          s.push_str(seg);
        }
      }
      if let Some(q) = query {
        s.push('?');
        for piece in q {
          s.push_str(piece);
        }
      }
      if let Some(f) = frag {
        s.push('#');
        for piece in f {
          s.push_str(piece);
        }
      }
      s
    })
}

proptest! {
  #[test]
  fn arbitrary_utf8_never_panics_and_validators_agree(s in "\\PC{0,64}") {
    let iri_res = Iri::parse(&s);
    assert_eq!(iri_res.is_ok(), validate::iri(&s).is_ok());
    if let Ok(iri) = iri_res {
      check_iri_ref_invariants(&s, iri.as_ref_iri());
      assert_eq!(IriRef::parse(&s), Ok(iri.as_ref_iri()));
    }

    let ref_res = IriRef::parse(&s);
    assert_eq!(ref_res.is_ok(), validate::iri_reference(&s).is_ok());
    if let Ok(ir) = ref_res {
      check_iri_ref_invariants(&s, ir);
    }

    let auth_res = IriAuthority::parse(&s);
    assert_eq!(auth_res.is_ok(), validate::iauthority(&s).is_ok());
    if let Ok(auth) = auth_res {
      check_authority_invariants(&s, auth);
    }
  }

  #[test]
  fn generated_valid_iris_recompose_and_borrow(s in arb_valid_iri()) {
    let iri = Iri::parse(&s).expect("generated IRI must parse");
    check_iri_ref_invariants(&s, iri.as_ref_iri());
    assert_eq!(validate::iri(&s), Ok(()));
    assert_eq!(validate::iri_reference(&s), Ok(()));
    assert_eq!(
      validate::absolute_iri(&s).is_ok(),
      iri.fragment().is_none()
    );
  }

  #[test]
  fn valid_uri_upcast_matches_iri_parse(s in "[a-zA-Z0-9:/?#@!$&'()*+,;=._~%\\[\\]-]{0,48}") {
    if let Ok(u) = uri::Uri::parse(&s) {
      let from_uri = Iri::from(u);
      let parsed = Iri::parse(&s).expect("every valid RFC 3986 URI is a valid RFC 3987 IRI");
      assert_eq!(from_uri, parsed);
      assert!(from_uri.is_ascii());
      assert_eq!(from_uri.scheme(), parsed.scheme());
      assert_eq!(from_uri.authority(), parsed.authority());
      assert_eq!(from_uri.path(), parsed.path());
      assert_eq!(from_uri.query(), parsed.query());
      assert_eq!(from_uri.fragment(), parsed.fragment());
    }
    if let Ok(ur) = uri::UriRef::parse(&s) {
      let from_uref = IriRef::from(ur);
      let parsed = IriRef::parse(&s).expect("every valid URI-reference is a valid IRI-reference");
      assert_eq!(from_uref, parsed);
      assert!(from_uref.is_ascii());
      assert_eq!(from_uref.is_relative(), parsed.is_relative());
      assert_eq!(from_uref.scheme(), parsed.scheme());
      assert_eq!(from_uref.authority(), parsed.authority());
      assert_eq!(from_uref.path(), parsed.path());
      assert_eq!(from_uref.query(), parsed.query());
      assert_eq!(from_uref.fragment(), parsed.fragment());
    }
  }

  #[test]
  fn iri_to_uri_is_valid_idempotent_and_exact_len(s in arb_valid_iri()) {
    let iri = Iri::parse(&s).expect("generated IRI parses");
    let need = iri.uri_len();
    let mut buf = vec![0u8; need];
    let written = iri.write_uri_into(&mut buf).expect("exact buffer fits");
    assert_eq!(written, need);

    let mut uri_buf = vec![0u8; need];
    let mapped = iri.to_uri_into(&mut uri_buf).expect("to_uri_into fits");
    assert_eq!(mapped.as_str().as_bytes(), &buf[..written]);
    assert_eq!(iri.to_uri().to_string(), mapped.as_str());
    assert_eq!(iri.as_uri().is_some(), iri.is_ascii());
    if let Some(u) = iri.as_uri() {
      assert_eq!(u.as_str(), mapped.as_str());
    }

    // §3.1 idempotence: upcasting mapped URI back to IRI and mapping again is identity.
    let as_iri = Iri::from(mapped);
    assert!(as_iri.is_ascii());
    assert_eq!(as_iri.uri_len(), mapped.as_str().len());
    let mut buf2 = vec![0u8; as_iri.uri_len()];
    let mapped2 = as_iri.to_uri_into(&mut buf2).expect("second mapping fits");
    assert_eq!(mapped2.as_str(), mapped.as_str());

    #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
    {
      assert_eq!(iri.to_uri_string(), mapped.as_str());
      let cow = iri.to_uri_cow();
      assert_eq!(cow.as_ref(), mapped.as_str());
      assert_eq!(matches!(cow, std::borrow::Cow::Borrowed(_)), iri.is_ascii());
    }
  }

  #[test]
  fn uri_to_iri_zero_reparse_parity_and_bidi_safety(
    s in "[a-zA-Z0-9:/?#@!$&'()*+,;=._~%\\-]{0,40}",
    extra in prop_oneof![
      Just(""),
      Just("%C3%A9"),
      Just("%e2%80%ae"),
      Just("%EE%80%80"),
      Just("%C0%AF"),
      Just("%ED%A0%80"),
      Just("%C3%C3%A9"),
      Just("%7e%41%2f"),
    ],
  ) {
    let candidate = format!("http://example.com/{extra}?q={extra}#{extra}");
    for raw in [candidate.as_str(), s.as_str()] {
      if let Ok(u) = uri::Uri::parse(raw) {
        let need = Iri::from_uri_len(u);
        assert!(need <= u.as_str().len());
        let mut buf = vec![0u8; need];
        let iri = Iri::from_uri_into(u, &mut buf).expect("exact buffer fits");
        assert_eq!(iri.as_str().len(), need);
        assert!(!iri.has_bidi_format_chars());

        let reparsed = Iri::parse(iri.as_str()).expect("from_uri_into emits valid IRI");
        assert_eq!(iri.scheme(), reparsed.scheme());
        assert_eq!(iri.authority(), reparsed.authority());
        assert_eq!(
          iri.authority().map(|a| a.host()),
          reparsed.authority().map(|a| a.host())
        );
        assert_eq!(iri.path(), reparsed.path());
        assert_eq!(iri.query(), reparsed.query());
        assert_eq!(iri.fragment(), reparsed.fragment());
        assert_eq!(iri.is_ascii(), reparsed.is_ascii());

        // Round-trip §3.1 -> §3.2 is idempotent.
        let mut rt_u_buf = vec![0u8; iri.uri_len()];
        let rt_u = iri.to_uri_into(&mut rt_u_buf).expect("round-trip to_uri_into");
        let mut rt_i_buf = vec![0u8; Iri::from_uri_len(rt_u)];
        let rt_i = Iri::from_uri_into(rt_u, &mut rt_i_buf).expect("round-trip from_uri_into");
        assert_eq!(rt_i.as_str(), iri.as_str());

        #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
        {
          assert_eq!(Iri::from_uri_string(u), iri.as_str());
          assert_eq!(Iri::from_uri_cow(u).as_ref(), iri.as_str());
        }
      }
    }
  }

  #[test]
  fn iri_resolution_matches_reparse_and_bounds(
    base_s in arb_valid_iri(),
    ref_s in prop_oneof![
      Just("".to_string()),
      Just("#frag-é".to_string()),
      Just("?q=\u{E000}".to_string()),
      Just("../δ".to_string()),
      Just("./é/./ü/../ö".to_string()),
      Just("/パス/../ア".to_string()),
      Just("//東京.jp/パス/../ア".to_string()),
      Just("x:/.//é".to_string()),
      Just("..//ö".to_string()),
      arb_valid_iri(),
    ],
  ) {
    let base = Iri::parse(&base_s).expect("base IRI parses");
    let reference = IriRef::parse(&ref_s).expect("ref parses");
    let max_len = base.resolved_max_len(reference);
    let mut buf = vec![0u8; max_len];
    match base.resolve_into(reference, &mut buf) {
      Ok(resolved) => {
        assert!(resolved.as_str().len() <= max_len);
        let reparsed = Iri::parse(resolved.as_str()).expect("resolved IRI parses");
        assert_eq!(resolved, reparsed);
        assert_eq!(resolved.scheme(), reparsed.scheme());
        assert_eq!(resolved.authority(), reparsed.authority());
        assert_eq!(
          resolved.authority().map(|a| a.host()),
          reparsed.authority().map(|a| a.host())
        );
        assert_eq!(resolved.path(), reparsed.path());
        assert_eq!(resolved.query(), reparsed.query());
        assert_eq!(resolved.fragment(), reparsed.fragment());
        assert_eq!(resolved.is_ascii(), reparsed.is_ascii());

        #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
        assert_eq!(
          base.resolve_to_string(reference).as_deref(),
          Ok(resolved.as_str())
        );
      }
      Err(ResolveError::AuthoritylessDoubleSlash) => {
        let mut empty = [];
        assert_eq!(
          base.resolve_into(reference, &mut empty).unwrap_err(),
          ResolveError::AuthoritylessDoubleSlash
        );
        #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
        assert_eq!(
          base.resolve_to_string(reference),
          Err(ResolveError::AuthoritylessDoubleSlash)
        );
      }
      Err(other) => panic!("unexpected resolve error {other:?}"),
    }
  }

  #[test]
  fn iri_normalize_is_idempotent_and_agrees_with_eq_normalized(s in arb_valid_iri()) {
    let iri = Iri::parse(&s).expect("generated IRI parses");
    for mode in [NormalizeMode::Syntax, NormalizeMode::Scheme] {
      assert!(iri.eq_normalized(&iri, mode));
      let max_len = iri.normalized_max_len(mode);
      let mut buf = vec![0u8; max_len];
      match iri.normalize_into(mode, &mut buf) {
        Ok(norm) => {
          assert!(iri.eq_normalized(&norm, mode));
          assert!(norm.eq_normalized(&iri, mode));
          let reparsed = Iri::parse(norm.as_str()).expect("normalized IRI parses");
          assert_eq!(norm, reparsed);
          assert_eq!(norm.is_ascii(), reparsed.is_ascii());

          let mut buf2 = vec![0u8; norm.normalized_max_len(mode)];
          let norm2 = norm
            .normalize_into(mode, &mut buf2)
            .expect("second normalize succeeds");
          assert_eq!(norm2.as_str(), norm.as_str());

          #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
          assert_eq!(iri.normalize_to_string(mode).as_deref(), Ok(norm.as_str()));
        }
        Err(NormalizeError::AuthoritylessDoubleSlash) => {
          let mut empty = [];
          assert_eq!(
            iri.normalize_into(mode, &mut empty).unwrap_err(),
            NormalizeError::AuthoritylessDoubleSlash
          );
        }
        Err(other) => panic!("unexpected normalize error {other:?}"),
      }
    }
  }

  #[test]
  fn iri_pct_encode_produces_valid_component_and_exact_len(s in "\\PC{0,48}") {
    type Validator = fn(&str) -> Result<(), iri_proto::IriError>;
    let validators: [(pct::IriEncodeSet, Validator); 5] = [
      (pct::IUSERINFO, validate::iuserinfo),
      (pct::IREG_NAME, validate::ireg_name),
      (pct::IPATH, validate::ipath),
      (pct::IQUERY, validate::iquery),
      (pct::IFRAGMENT, validate::ifragment),
    ];
    for (set, validator) in validators {
      let need = pct::encoded_len(&s, set).expect("small string fits usize");
      let mut buf = vec![0u8; need];
      let n = pct::encode_into(&s, set, &mut buf).expect("exact buffer fits");
      assert_eq!(n, need);
      let out = core::str::from_utf8(&buf[..n]).expect("valid UTF-8");
      assert_eq!(pct::encode(&s, set).to_string(), out);
      assert_eq!(validator(out), Ok(()));
      // No bidi formatting control ever survives unencoded.
      assert!(!out.chars().any(validate::is_bidi_format_char));

      #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
      {
        let cow = pct::encode_to_cow(&s, set);
        assert_eq!(cow.as_ref(), out);
        assert_eq!(
          matches!(cow, std::borrow::Cow::Borrowed(_)),
          need == s.len()
        );
      }

      #[cfg(all(
        feature = "cower",
        any(feature = "alloc", feature = "std", feature = "no-atomic")
      ))]
      {
        let cow: cower::Cow<'_, str> = pct::encode_to_cower(&s, set);
        assert_eq!(cow.as_ref(), out);
        assert_eq!(cow.is_borrowed(), need == s.len());
        let tried: cower::Cow<'_, str> = pct::try_encode_to_cower(&s, set).expect("String grows");
        assert_eq!(tried.as_ref(), out);
        assert_eq!(tried.is_borrowed(), need == s.len());
      }
    }
  }
}

#[cfg(all(
  feature = "cower",
  any(feature = "alloc", feature = "std", feature = "no-atomic")
))]
proptest! {
  #[test]
  fn iri_cower_agrees_with_std_helpers(raw in arb_valid_iri()) {
    let iri = Iri::parse(&raw).expect("generated IRI is valid");

    let uri_cow: cower::Cow<'_, str> = iri.to_uri_cower();
    let uri_std = iri.to_uri_cow();
    assert_eq!(uri_cow.as_ref(), uri_std.as_ref());
    assert_eq!(uri_cow.is_borrowed(), iri.is_ascii());

    let uri_try: cower::Cow<'_, str> = iri.try_to_uri_cower().expect("String grows");
    assert_eq!(uri_try.as_ref(), uri_std.as_ref());
    assert_eq!(uri_try.is_borrowed(), iri.is_ascii());

    let parsed_uri = uri::Uri::parse(uri_std.as_ref()).expect("mapped URI is valid");
    let back_std = Iri::from_uri_cow(parsed_uri);
    let back_cow: cower::Cow<'_, str> = Iri::from_uri_cower(parsed_uri);
    let back_try: cower::Cow<'_, str> = Iri::try_from_uri_cower(parsed_uri).expect("String grows");
    assert_eq!(back_cow.as_ref(), back_std.as_ref());
    assert_eq!(back_try.as_ref(), back_std.as_ref());
    assert_eq!(
      back_cow.is_borrowed(),
      matches!(back_std, std::borrow::Cow::Borrowed(_))
    );
    assert_eq!(back_try.is_borrowed(), back_cow.is_borrowed());

    for mode in [NormalizeMode::Syntax, NormalizeMode::Scheme] {
      let want = iri.normalize_to_string(mode);
      let got: Result<cower::Cow<'_, str>, NormalizeError> = iri.normalize_to_cower(mode);
      match (want, got) {
        (Ok(w), Ok(g)) => {
          assert_eq!(g.as_ref(), w);
          assert_eq!(g.is_borrowed(), w == iri.as_str());
        }
        (Err(e1), Err(e2)) => assert_eq!(e1, e2),
        (w, g) => panic!("normalize_to_cower mismatch for {raw:?}: want {w:?}, got {g:?}"),
      }
    }
  }
}
