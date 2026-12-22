use super::*;
use crate::{
  debug_probe::{Rendered, assert_withholds_all},
  error::UriErrorKind,
};

#[test]
fn representation_fits_nine_words_and_twelve_word_cap() {
  assert_eq!(
    core::mem::size_of::<UriRef<'static>>(),
    9 * core::mem::size_of::<usize>()
  );
  assert_eq!(
    core::mem::size_of::<Uri<'static>>(),
    9 * core::mem::size_of::<usize>()
  );
  assert!(core::mem::size_of::<UriRef<'static>>() <= 12 * core::mem::size_of::<usize>());
  assert!(core::mem::size_of::<Uri<'static>>() <= 12 * core::mem::size_of::<usize>());
}

#[test]
fn debug_redaction_withholds_all_markers_on_parsed_types() {
  let full = "SCHEMEMARK://USERMARK:PASSMARK@HOSTMARK:987654321/PATHMARK?QUERYMARK#FRAGMARK";
  let markers = [
    "SCHEMEMARK",
    "USERMARK",
    "PASSMARK",
    "HOSTMARK",
    "987654321",
    "PATHMARK",
    "QUERYMARK",
    "FRAGMARK",
  ];
  let uri = Uri::parse(full).expect("full marker URI parses");
  let uri_ref = UriRef::parse(full).expect("full marker URI-reference parses");
  assert_withholds_all(&uri, full.as_bytes(), &markers);
  assert_withholds_all(&uri_ref, full.as_bytes(), &markers);

  let auth = uri.authority().expect("authority present");
  assert_withholds_all(
    &auth,
    auth.as_str().as_bytes(),
    &["USERMARK", "PASSMARK", "HOSTMARK", "987654321"],
  );

  let v4 = "http://203.0.113.77/";
  let host_v4 = Uri::parse(v4).unwrap().authority().unwrap().host();
  assert_withholds_all(&host_v4, v4.as_bytes(), &["203.0.113.77"]);

  let v6 = "http://[2001:db8::c0de:face]/";
  let host_v6 = Uri::parse(v6).unwrap().authority().unwrap().host();
  assert_withholds_all(&host_v6, v6.as_bytes(), &["c0de:face"]);

  let vfut = "http://[v7.MARKFUT]/";
  let host_vfut = Uri::parse(vfut).unwrap().authority().unwrap().host();
  assert_withholds_all(&host_vfut, vfut.as_bytes(), &["MARKFUT"]);
}

#[test]
fn host_debug_prints_variant_and_len_only() {
  let u = Uri::parse("http://[::1]/").unwrap();
  let host = u.authority().unwrap().host();
  assert_eq!(Rendered::debug(&host).as_str(), "Ipv6 { len: 3, .. }");
}

#[test]
fn error_debug_and_display_withhold_input_markers() {
  let bad_inputs = [
    ("SCHEMEMARK!", true, UriErrorKind::Scheme),
    ("http://USERMARK @h/", true, UriErrorKind::Userinfo),
    ("http://HOSTMARK /", true, UriErrorKind::Host),
    ("http://[IPMARK/", true, UriErrorKind::IpLiteral),
    ("http://h:PORTMARK/", true, UriErrorKind::Port),
    ("http://h/PATHMARK ", true, UriErrorKind::Path),
    ("_COLONMARK:x", false, UriErrorKind::ColonInFirstSegment),
    ("http://h/?QUERYMARK ", true, UriErrorKind::Query),
    ("http://h/#FRAGMARK ", true, UriErrorKind::Fragment),
    ("http://h/%MARK", true, UriErrorKind::Percent),
  ];
  for (input, as_uri, want_kind) in bad_inputs {
    let err = if as_uri {
      Uri::parse(input).unwrap_err()
    } else {
      UriRef::parse(input).unwrap_err()
    };
    assert_eq!(err.kind(), want_kind, "{input}");
    assert_withholds_all(&err, input.as_bytes(), &["MARK"]);
    let disp = Rendered::new(format_args!("{err}"));
    assert!(!disp.as_str().contains("MARK"), "{input}");
  }
}

#[test]
fn display_and_conversions_preserve_input_verbatim() {
  let s = "HTTPS://u%41@Example.COM:080/a/b?q#f";
  let uri = Uri::parse(s).unwrap();
  assert_eq!(Rendered::new(format_args!("{uri}")).as_str(), s);
  assert!(uri.scheme_is("https"));

  let uri_ref: UriRef<'_> = uri.into();
  assert!(!uri_ref.is_relative());
  assert_eq!(Rendered::new(format_args!("{uri_ref}")).as_str(), s);
  let upgraded = uri_ref.as_uri().expect("has scheme");
  assert_eq!(upgraded.as_str(), s);

  let rel = UriRef::parse("/rel?q#f").unwrap();
  assert!(rel.is_relative());
  assert!(rel.as_uri().is_none());
  assert!(!rel.scheme_is("http"));
  assert_eq!(Rendered::new(format_args!("{rel}")).as_str(), "/rel?q#f");

  let auth = Authority::parse("u@[::1]:8080").unwrap();
  assert_eq!(
    Rendered::new(format_args!("{auth}")).as_str(),
    "u@[::1]:8080"
  );
  assert_eq!(auth.host().as_str(), "::1");
  assert_eq!(auth.host_str(), "[::1]");
  assert_eq!(auth.port_str(), Some("8080"));
  assert_eq!(auth.port(), Ok(Some(8080)));
}

#[test]
fn port_parsing_handles_empty_zero_max_and_overflow() {
  assert_eq!(Authority::parse("h").unwrap().port(), Ok(None));
  assert_eq!(Authority::parse("h:").unwrap().port(), Ok(None));
  assert_eq!(Authority::parse("h:0").unwrap().port(), Ok(Some(0)));
  assert_eq!(Authority::parse("h:000").unwrap().port(), Ok(Some(0)));
  assert_eq!(
    Authority::parse("h:0065535").unwrap().port(),
    Ok(Some(65535))
  );
  assert_eq!(
    Authority::parse("h:65536").unwrap().port(),
    Err(PortTooLarge)
  );
  assert_eq!(
    Authority::parse("h:99999999999999999999").unwrap().port(),
    Err(PortTooLarge)
  );
  let err_disp = Rendered::new(format_args!("{PortTooLarge}"));
  assert_eq!(err_disp.as_str(), "port number exceeds 65535");
  let _: &dyn core::error::Error = &PortTooLarge;
}

#[test]
fn host_kind_disambiguation_and_errors() {
  assert_eq!(
    Uri::parse("http://01.2.3.4/")
      .unwrap()
      .authority()
      .unwrap()
      .host()
      .as_str(),
    "01.2.3.4"
  );
  assert!(matches!(
    Uri::parse("http://1.2.3.4/")
      .unwrap()
      .authority()
      .unwrap()
      .host(),
    Host::Ipv4("1.2.3.4")
  ));
  assert!(matches!(
    Uri::parse("http://256.1.1.1/")
      .unwrap()
      .authority()
      .unwrap()
      .host(),
    Host::RegName("256.1.1.1")
  ));
  assert_eq!(
    Authority::parse("a/b@c").unwrap_err(),
    UriError::new(UriErrorKind::Host, 1)
  );
  assert_eq!(
    Authority::parse("a b@c").unwrap_err(),
    UriError::new(UriErrorKind::Userinfo, 1)
  );
  assert_eq!(
    Authority::parse("a:b/c@d").unwrap_err(),
    UriError::new(UriErrorKind::Port, 2)
  );
  assert_eq!(
    Authority::parse("a:80/c@d").unwrap_err(),
    UriError::new(UriErrorKind::Port, 4)
  );
  assert_eq!(
    Authority::parse("h:%zz").unwrap_err(),
    UriError::new(UriErrorKind::Port, 2)
  );
  assert_eq!(
    Authority::parse("u@h:%zz").unwrap_err(),
    UriError::new(UriErrorKind::Port, 4)
  );
  assert_eq!(
    Uri::parse("http://h:%zz/").unwrap_err(),
    UriError::new(UriErrorKind::Port, 9)
  );
  assert_eq!(
    Uri::parse("http://[::1]:%zz/").unwrap_err(),
    UriError::new(UriErrorKind::Port, 13)
  );
  assert_eq!(
    Uri::parse("http://h:%38%zz/").unwrap_err(),
    UriError::new(UriErrorKind::Port, 9)
  );
  assert_eq!(
    Uri::parse("http://h:%38 /").unwrap_err(),
    UriError::new(UriErrorKind::Port, 9)
  );
  assert_eq!(
    Uri::parse("http://h:8a /").unwrap_err(),
    UriError::new(UriErrorKind::Port, 10)
  );
  assert_eq!(
    Uri::parse("http://u:%zz@h/").unwrap_err(),
    UriError::new(UriErrorKind::Percent, 9)
  );
  let user_pct = Uri::parse("http://u:%41@h/").unwrap();
  assert_eq!(user_pct.authority().unwrap().userinfo(), Some("u:%41"));
  assert_eq!(
    Authority::parse(":8a").unwrap_err(),
    UriError::new(UriErrorKind::Port, 2)
  );
  let rel_orders = UriRef::parse("orders/123").unwrap();
  assert!(rel_orders.is_relative());
  assert_eq!(rel_orders.path(), "orders/123");
  let rel_scheme_chars = UriRef::parse("a+b-c.1/x?q#f").unwrap();
  assert!(rel_scheme_chars.is_relative());
  assert_eq!(rel_scheme_chars.path(), "a+b-c.1/x");
  assert_eq!(rel_scheme_chars.query(), Some("q"));
  assert_eq!(rel_scheme_chars.fragment(), Some("f"));
  assert_eq!(
    UriRef::parse("a_b:c").unwrap_err(),
    UriError::new(UriErrorKind::ColonInFirstSegment, 3)
  );
  assert_eq!(
    UriRef::parse("a%4").unwrap_err(),
    UriError::new(UriErrorKind::Percent, 1)
  );
  assert_eq!(slice_str("abc", 0, 3), "abc");
  assert_eq!(ascii(b"abc"), "abc");
  assert_eq!(ascii(&[0xFF]), "");
}

#[test]
fn resolve_error_and_resolved_uri_debug_redaction_and_precedence() {
  use core::error::Error as _;

  let base = Uri::parse("SCHEMEMARK://USERMARK:PASSMARK@HOSTMARK:8080/DROPSEG/KEEPSEG").unwrap();
  let ref_ = UriRef::parse("../NEWPATHMARK?QUERYMARK#FRAGMARK").unwrap();
  let markers = [
    "SCHEMEMARK",
    "USERMARK",
    "PASSMARK",
    "HOSTMARK",
    "8080",
    "NEWPATHMARK",
    "QUERYMARK",
    "FRAGMARK",
  ];
  let max_len = base.resolved_max_len(ref_);
  let mut buf = [0u8; 128];
  let resolved = base.resolve_into(ref_, &mut buf[..max_len]).unwrap();
  assert_withholds_all(&resolved, resolved.as_str().as_bytes(), &markers);

  let mut tiny = [0xAAu8; 2];
  let err_small = base.resolve_into(ref_, &mut tiny).unwrap_err();
  assert_eq!(
    err_small,
    ResolveError::BufferTooSmall(crate::BufferTooSmall {
      need: max_len,
      have: 2,
    })
  );
  assert!(err_small.source().is_some());
  assert_eq!(tiny, [0xAAu8; 2]);
  assert_withholds_all(&err_small, resolved.as_str().as_bytes(), &markers);
  let disp_small = Rendered::new(format_args!("{err_small}"));
  assert!(!disp_small.as_str().contains("MARK"));

  // F12 precedence: AuthoritylessDoubleSlash wins over BufferTooSmall on &mut [].
  let authless = Uri::parse("s:").unwrap();
  let dbl = UriRef::parse(".///bar").unwrap();
  let err_dbl = authless.resolve_into(dbl, &mut []).unwrap_err();
  assert_eq!(err_dbl, ResolveError::AuthoritylessDoubleSlash);
  assert!(err_dbl.source().is_none());
  assert_withholds_all(&err_dbl, b"bar", &["bar"]);
  let disp_dbl = Rendered::new(format_args!("{err_dbl}"));
  assert_eq!(
    disp_dbl.as_str(),
    "resolved URI has no authority and path begins with '//'"
  );
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn resolve_to_string_works_on_heap_tiers() {
  let base = Uri::parse("http://u:p@a:80/b/c?q#f").unwrap();
  let ref_ = UriRef::parse("../g?y#z").unwrap();
  assert_eq!(
    base.resolve_to_string(ref_).as_deref(),
    Ok("http://u:p@a:80/g?y#z")
  );

  let authless = Uri::parse("s:").unwrap();
  let dbl = UriRef::parse(".///bar").unwrap();
  assert_eq!(
    authless.resolve_to_string(dbl),
    Err(ResolveError::AuthoritylessDoubleSlash)
  );

  let big_seg = "a".repeat(1024);
  let big_base_str = std::format!("https://h/{big_seg}/p");
  let big_base = Uri::parse(&big_base_str).unwrap();
  let short_ref = UriRef::parse("../0").unwrap();
  let compact = big_base.resolve_to_string(short_ref).unwrap();
  assert_eq!(compact, "https://h/0");
  assert!(compact.capacity() <= compact.len() * 2);
}

#[test]
fn normalize_error_and_normalized_uri_debug_redaction_and_precedence() {
  use core::error::Error as _;

  let input =
    "SCHEMEMARK://USERMARK:PASSMARK@HOSTMARK:8080/DROPSEG/../KEEPSEG%7e?QUERYMARK%7e#FRAGMARK%7e";
  let uri = Uri::parse(input).unwrap();
  let markers = [
    "schememark",
    "USERMARK",
    "PASSMARK",
    "hostmark",
    "8080",
    "KEEPSEG",
    "QUERYMARK",
    "FRAGMARK",
  ];
  let max_len = uri.normalized_max_len(NormalizeMode::Scheme);
  let mut buf = [0u8; 128];
  let norm = uri
    .normalize_into(NormalizeMode::Scheme, &mut buf[..max_len])
    .unwrap();
  assert_withholds_all(&norm, norm.as_str().as_bytes(), &markers);

  let mut tiny = [0xAAu8; 2];
  let err_small = uri
    .normalize_into(NormalizeMode::Scheme, &mut tiny)
    .unwrap_err();
  assert_eq!(
    err_small,
    NormalizeError::BufferTooSmall(crate::BufferTooSmall {
      need: max_len,
      have: 2,
    })
  );
  assert!(err_small.source().is_some());
  assert_eq!(tiny, [0xAAu8; 2]);
  assert_withholds_all(&err_small, norm.as_str().as_bytes(), &markers);
  let disp_small = Rendered::new(format_args!("{err_small}"));
  assert!(!disp_small.as_str().contains("MARK"));

  // F12 precedence: AuthoritylessDoubleSlash wins over BufferTooSmall on &mut [].
  let authless = Uri::parse("s:/.//SECRETMARK").unwrap();
  let err_dbl = authless
    .normalize_into(NormalizeMode::Syntax, &mut [])
    .unwrap_err();
  assert_eq!(err_dbl, NormalizeError::AuthoritylessDoubleSlash);
  assert!(err_dbl.source().is_none());
  assert_withholds_all(&err_dbl, b"SECRETMARK", &["SECRETMARK"]);
  let disp_dbl = Rendered::new(format_args!("{err_dbl}"));
  assert_eq!(
    disp_dbl.as_str(),
    "normalized URI has no authority and path begins with '//'"
  );
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn normalize_to_string_works_on_heap_tiers() {
  let uri = Uri::parse("HTTP://U%7e@Example.COM:0080/a/../b%7e?q=%7e#f=%41").unwrap();
  assert_eq!(
    uri.normalize_to_string(NormalizeMode::Syntax).as_deref(),
    Ok("http://U~@example.com:0080/b~?q=~#f=A")
  );
  assert_eq!(
    uri.normalize_to_string(NormalizeMode::Scheme).as_deref(),
    Ok("http://U~@example.com/b~?q=~#f=A")
  );

  let authless = Uri::parse("s:/%2e//bar").unwrap();
  assert_eq!(
    authless.normalize_to_string(NormalizeMode::Syntax),
    Err(NormalizeError::AuthoritylessDoubleSlash)
  );

  let big_seg = "a".repeat(1024);
  let big_uri_str = std::format!("https://H:443/{big_seg}/../0");
  let big_uri = Uri::parse(&big_uri_str).unwrap();
  let compact = big_uri.normalize_to_string(NormalizeMode::Scheme).unwrap();
  assert_eq!(compact, "https://h/0");
  assert!(compact.capacity() <= compact.len() * 2);
}

#[test]
fn without_fragment_strips_fragment_across_shapes_and_preserves_components() {
  for (input, want, want_query) in [
    (
      "https://user:pass@[2001:db8::1]:8443/v1/items?page=2#section",
      "https://user:pass@[2001:db8::1]:8443/v1/items?page=2",
      Some("page=2"),
    ),
    (
      "https://example.org/People.html#tim",
      "https://example.org/People.html",
      None,
    ),
    (
      "https://example.org/People.html#",
      "https://example.org/People.html",
      None,
    ),
    (
      "https://example.org/People.html?#",
      "https://example.org/People.html?",
      Some(""),
    ),
    (
      "https://example.org/People.html",
      "https://example.org/People.html",
      None,
    ),
    ("urn:example:animal#top", "urn:example:animal", None),
  ] {
    let u = Uri::parse(input).unwrap();
    let stripped = u.without_fragment();
    assert_eq!(stripped.as_str(), want);
    assert_eq!(stripped.scheme(), u.scheme());
    assert_eq!(
      stripped.authority().map(|a| (
        a.as_str(),
        a.userinfo(),
        a.host_str(),
        a.port_str(),
        a.port()
      )),
      u.authority().map(|a| (
        a.as_str(),
        a.userinfo(),
        a.host_str(),
        a.port_str(),
        a.port()
      ))
    );
    assert_eq!(stripped.path(), u.path());
    assert_eq!(stripped.query(), want_query);
    assert_eq!(stripped.fragment(), None);
    assert_eq!(stripped.without_fragment().as_str(), want);
  }
}

#[test]
fn redirect_recipe_handles_rfc9110_location_with_fragment() {
  use crate::{BaseEndpoint, Endpoint, EndpointErrorKind};

  // Direct Endpoint request URI + RFC 9110 §10.2.2 example `Location: /People.html#tim`.
  let sent = Endpoint::parse("https://example.org/docs/index.html").unwrap();
  let loc = UriRef::parse("/People.html#tim").unwrap();
  let mut buf = [0u8; 64];
  let bound = sent.uri().resolved_max_len(loc);
  let resolved = sent.uri().resolve_into(loc, &mut buf[..bound]).unwrap();
  assert_eq!(resolved.as_str(), "https://example.org/People.html#tim");
  assert_eq!(resolved.fragment(), Some("tim"));
  assert_eq!(
    Endpoint::from_uri(resolved).unwrap_err().kind(),
    EndpointErrorKind::Fragment
  );
  let target = Endpoint::from_uri(resolved.without_fragment()).unwrap();
  assert_eq!(target.as_str(), "https://example.org/People.html");
  assert_eq!(target.port(), 443);
  assert_eq!(target.path_and_query(), "/People.html");

  // After a `BaseEndpoint::join`, resolve against the joined request URI (not the base).
  let base = BaseEndpoint::parse("https://example.org/api/v1").unwrap();
  let joined = base.join("orders/42").unwrap();
  let mut req_buf = [0u8; 64];
  let req_len = joined.write_into(&mut req_buf).unwrap();
  let req_str = core::str::from_utf8(&req_buf[..req_len]).unwrap();
  let req_uri = Uri::parse(req_str).unwrap();

  let rel_loc = UriRef::parse("status#top").unwrap();
  let mut rel_buf = [0u8; 64];
  let rel_bound = req_uri.resolved_max_len(rel_loc);
  let rel_resolved = req_uri
    .resolve_into(rel_loc, &mut rel_buf[..rel_bound])
    .unwrap();
  assert_eq!(
    rel_resolved.as_str(),
    "https://example.org/api/v1/orders/status#top"
  );
  let rel_target = Endpoint::from_uri(rel_resolved.without_fragment()).unwrap();
  assert_eq!(
    rel_target.as_str(),
    "https://example.org/api/v1/orders/status"
  );

  let abs_loc = UriRef::parse("/People.html#tim").unwrap();
  let mut abs_buf = [0u8; 64];
  let abs_bound = req_uri.resolved_max_len(abs_loc);
  let abs_resolved = req_uri
    .resolve_into(abs_loc, &mut abs_buf[..abs_bound])
    .unwrap();
  let abs_target = Endpoint::from_uri(abs_resolved.without_fragment()).unwrap();
  assert_eq!(abs_target.as_str(), "https://example.org/People.html");
}
