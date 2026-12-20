use super::*;
use crate::debug_probe::{Rendered, assert_withholds_all};

#[test]
fn representation_fits_nine_words_and_twelve_word_cap() {
  assert_eq!(
    core::mem::size_of::<IriRef<'static>>(),
    9 * core::mem::size_of::<usize>()
  );
  assert_eq!(
    core::mem::size_of::<Iri<'static>>(),
    9 * core::mem::size_of::<usize>()
  );
  assert!(core::mem::size_of::<IriRef<'static>>() <= 12 * core::mem::size_of::<usize>());
  assert!(core::mem::size_of::<Iri<'static>>() <= 12 * core::mem::size_of::<usize>());
}

#[test]
fn table_a_parser_and_ucschar_iprivate_boundary_vectors() {
  let iri = Iri::parse("http://résumé.example.org/").unwrap();
  assert_eq!(iri.scheme(), "http");
  assert_eq!(
    iri.authority().unwrap().host(),
    IriHost::RegName("résumé.example.org")
  );
  assert_eq!(iri.path(), "/");
  assert!(!iri.is_ascii());

  let iri = Iri::parse("http://www.example.org/Dürst").unwrap();
  assert_eq!(iri.path(), "/Dürst");
  assert!(iri.authority().unwrap().is_ascii());
  assert!(!iri.is_ascii());

  let iri = Iri::parse("http://example.com/\u{10300}\u{10301}\u{10302}").unwrap();
  assert_eq!(iri.path(), "/\u{10300}\u{10301}\u{10302}");

  let iri = Iri::parse("http://東京.jp/パス?クエリ=\u{E000}#フラグ").unwrap();
  assert_eq!(iri.authority().unwrap().host(), IriHost::RegName("東京.jp"));
  assert_eq!(iri.path(), "/パス");
  assert_eq!(iri.query(), Some("クエリ=\u{E000}"));
  assert_eq!(iri.fragment(), Some("フラグ"));

  let iri = Iri::parse("http://[::1]/é").unwrap();
  assert_eq!(iri.authority().unwrap().host(), IriHost::Ipv6("::1"));
  assert_eq!(iri.authority().unwrap().host_str(), "[::1]");
  assert_eq!(iri.path(), "/é");

  let iri = Iri::parse("http://[v1.a]/é").unwrap();
  assert_eq!(iri.authority().unwrap().host(), IriHost::IpvFuture("v1.a"));
  assert_eq!(iri.authority().unwrap().host_str(), "[v1.a]");
  assert_eq!(iri.path(), "/é");

  assert_eq!(
    Iri::parse("http://[v1.é]/").unwrap_err(),
    IriError::new(IriErrorKind::IpLiteral, 7)
  );
  assert_eq!(
    Iri::parse("http://é:80é/").unwrap_err(),
    IriError::new(IriErrorKind::Port, 12)
  );

  // ucschar / iprivate boundary vectors from Table A
  assert_eq!(
    Iri::parse("http://h/\u{009F}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert!(Iri::parse("http://h/\u{00A0}").is_ok());
  assert!(Iri::parse("http://h/\u{D7FF}").is_ok());
  assert_eq!(
    Iri::parse("http://h/\u{E000}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert!(Iri::parse("http://h/?\u{E000}").is_ok());
  assert_eq!(
    Iri::parse("http://h/#\u{E000}").unwrap_err(),
    IriError::new(IriErrorKind::Fragment, 10)
  );
  assert_eq!(
    Iri::parse("http://h/\u{F8FF}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert!(Iri::parse("http://h/?\u{F8FF}").is_ok());
  assert!(Iri::parse("http://h/\u{F900}").is_ok());
  assert!(Iri::parse("http://h/\u{FDCF}").is_ok());
  assert_eq!(
    Iri::parse("http://h/\u{FDD0}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert_eq!(
    Iri::parse("http://h/\u{FDEF}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert!(Iri::parse("http://h/\u{FDF0}").is_ok());
  assert!(Iri::parse("http://h/\u{FFEF}").is_ok());
  assert_eq!(
    Iri::parse("http://h/\u{FFF0}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert_eq!(
    Iri::parse("http://h/\u{FFFD}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert!(Iri::parse("http://h/\u{10000}").is_ok());
  assert!(Iri::parse("http://h/\u{1FFFD}").is_ok());
  assert_eq!(
    Iri::parse("http://h/\u{1FFFE}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert_eq!(
    Iri::parse("http://h/\u{DFFFE}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert!(Iri::parse("http://h/\u{DFFFD}").is_ok());
  assert_eq!(
    Iri::parse("http://h/\u{E0000}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert_eq!(
    Iri::parse("http://h/\u{E0FFF}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert!(Iri::parse("http://h/\u{E1000}").is_ok());
  assert!(Iri::parse("http://h/\u{EFFFD}").is_ok());
  assert_eq!(
    Iri::parse("http://h/\u{EFFFE}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert_eq!(
    Iri::parse("http://h/\u{F0000}").unwrap_err(),
    IriError::new(IriErrorKind::Path, 9)
  );
  assert!(Iri::parse("http://h/?\u{F0000}").is_ok());
  assert!(Iri::parse("http://h/?\u{FFFFD}").is_ok());
  assert_eq!(
    Iri::parse("http://h/?\u{FFFFE}").unwrap_err(),
    IriError::new(IriErrorKind::Query, 10)
  );
  assert!(Iri::parse("http://h/?\u{100000}").is_ok());
  assert!(Iri::parse("http://h/?\u{10FFFD}").is_ok());
  assert_eq!(
    Iri::parse("http://h/?\u{10FFFE}").unwrap_err(),
    IriError::new(IriErrorKind::Query, 10)
  );

  assert_eq!(
    Iri::parse("é:foo").unwrap_err(),
    IriError::new(IriErrorKind::Scheme, 0)
  );
  assert_eq!(
    IriRef::parse("é:foo").unwrap_err(),
    IriError::new(IriErrorKind::ColonInFirstSegment, 2)
  );
  assert_eq!(
    IriRef::parse("aé:foo").unwrap_err(),
    IriError::new(IriErrorKind::ColonInFirstSegment, 3)
  );

  let rel = IriRef::parse("./é:foo").unwrap();
  assert!(rel.is_relative());
  assert_eq!(rel.scheme(), None);
  assert_eq!(rel.path(), "./é:foo");

  let net = IriRef::parse("//é/ü").unwrap();
  assert!(net.is_relative());
  assert_eq!(net.authority().unwrap().host(), IriHost::RegName("é"));
  assert_eq!(net.path(), "/ü");

  assert_eq!(
    Iri::parse("http://a é@h/").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 8)
  );
  assert_eq!(
    Iri::parse("http://\u{E000}@h/").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 7)
  );
  assert_eq!(
    Iri::parse("http://h/é%2").unwrap_err(),
    IriError::new(IriErrorKind::Percent, 11)
  );
}

#[test]
fn scheme_and_relative_disambiguation_precedence() {
  assert_eq!(
    Iri::parse("").unwrap_err(),
    IriError::new(IriErrorKind::MissingScheme, 0)
  );
  assert_eq!(
    Iri::parse("/path").unwrap_err(),
    IriError::new(IriErrorKind::MissingScheme, 0)
  );
  assert_eq!(
    Iri::parse("//host/path").unwrap_err(),
    IriError::new(IriErrorKind::MissingScheme, 0)
  );
  assert_eq!(
    Iri::parse("foo").unwrap_err(),
    IriError::new(IriErrorKind::MissingScheme, 0)
  );
  assert_eq!(
    Iri::parse(":foo").unwrap_err(),
    IriError::new(IriErrorKind::MissingScheme, 0)
  );
  assert_eq!(
    Iri::parse("1abc:foo").unwrap_err(),
    IriError::new(IriErrorKind::Scheme, 0)
  );
  assert_eq!(
    Iri::parse("aé:foo").unwrap_err(),
    IriError::new(IriErrorKind::Scheme, 1)
  );
  assert_eq!(
    Iri::parse("a_b:foo").unwrap_err(),
    IriError::new(IriErrorKind::Scheme, 1)
  );
  assert_eq!(
    Iri::parse("a/b:c").unwrap_err(),
    IriError::new(IriErrorKind::MissingScheme, 0)
  );

  // Invalid byte before `:` in relative ref reports Path, not ColonInFirstSegment.
  assert_eq!(
    IriRef::parse("a b:c").unwrap_err(),
    IriError::new(IriErrorKind::Path, 1)
  );
  assert_eq!(
    IriRef::parse(":foo").unwrap_err(),
    IriError::new(IriErrorKind::ColonInFirstSegment, 0)
  );
  assert_eq!(
    IriRef::parse("\u{E000}:foo").unwrap_err(),
    IriError::new(IriErrorKind::Path, 0)
  );
}

#[test]
fn debug_redaction_withholds_all_nine_spec_markers() {
  let full =
    "https://s3cr3t-üs3r:p4ss-ö@priv-höst.internal:8443/s3ns1t1ve/päth?t0k3n=αβγ\u{E000}#fr4g-秘密";
  let markers = [
    "s3cr3t",
    "üs3r",
    "p4ss",
    "priv-höst",
    "8443",
    "s3ns1t1ve",
    "t0k3n",
    "αβγ",
    "秘密",
  ];
  let iri = Iri::parse(full).expect("marker IRI parses");
  let iri_ref = IriRef::parse(full).expect("marker IRI-reference parses");
  assert_withholds_all(&iri, full.as_bytes(), &markers);
  assert_withholds_all(&iri_ref, full.as_bytes(), &markers);

  let auth = iri.authority().expect("authority present");
  assert_withholds_all(
    &auth,
    auth.as_str().as_bytes(),
    &["s3cr3t", "üs3r", "p4ss", "priv-höst", "8443"],
  );
  let host = auth.host();
  assert_withholds_all(&host, host.as_str().as_bytes(), &["priv-höst"]);

  let mapped = iri.to_uri();
  assert_withholds_all(&mapped, full.as_bytes(), &markers);
  let mapped_ref = iri_ref.to_uri();
  assert_withholds_all(&mapped_ref, full.as_bytes(), &markers);

  let v4 = "http://203.0.113.77/";
  let host_v4 = Iri::parse(v4).unwrap().authority().unwrap().host();
  assert_withholds_all(&host_v4, v4.as_bytes(), &["203.0.113.77"]);

  let v6 = "http://[2001:db8::c0de:face]/";
  let host_v6 = Iri::parse(v6).unwrap().authority().unwrap().host();
  assert_withholds_all(&host_v6, v6.as_bytes(), &["c0de:face"]);

  let vfut = "http://[v7.MARKFUT]/";
  let host_vfut = Iri::parse(vfut).unwrap().authority().unwrap().host();
  assert_withholds_all(&host_vfut, vfut.as_bytes(), &["MARKFUT"]);
}

#[test]
fn host_debug_and_display_contract() {
  let u = Iri::parse("http://[::1]/").unwrap();
  let host = u.authority().unwrap().host();
  assert_eq!(
    Rendered::debug(&host).as_str(),
    "IriHost { variant: \"Ipv6\", len: 3, is_ascii: true, .. }"
  );
  assert_eq!(Rendered::new(format_args!("{host}")).as_str(), "[::1]");

  let vfut = Iri::parse("http://[v1.a]/")
    .unwrap()
    .authority()
    .unwrap()
    .host();
  assert_eq!(Rendered::new(format_args!("{vfut}")).as_str(), "[v1.a]");

  let reg = Iri::parse("http://東京.jp/")
    .unwrap()
    .authority()
    .unwrap()
    .host();
  assert_eq!(Rendered::new(format_args!("{reg}")).as_str(), "東京.jp");
  assert!(!reg.is_ascii());

  let v4 = Iri::parse("http://192.0.2.1/")
    .unwrap()
    .authority()
    .unwrap()
    .host();
  assert_eq!(Rendered::new(format_args!("{v4}")).as_str(), "192.0.2.1");
  assert!(v4.is_ascii());
}

#[test]
fn from_uri_proto_zero_reparse_conversions() {
  for s in [
    "http://user:pw@example.com:8080/a/b?q=1#f",
    "https://192.0.2.1:443/",
    "http://[2001:db8::1]:80/p",
    "http://[v1.fe80:a]/",
    "file:///etc/hosts",
    "mailto:user@example.com",
    "urn:example:animal:ferret:nose?q#f",
    "http://example.com:?#",
  ] {
    let uri = uri_proto::Uri::parse(s).unwrap();
    let iri_from_uri = Iri::from(uri);
    let iri_parsed = Iri::parse(s).unwrap();
    assert_eq!(iri_from_uri, iri_parsed);
    assert!(iri_from_uri.is_ascii());
    assert_eq!(iri_from_uri.scheme(), iri_parsed.scheme());
    assert_eq!(iri_from_uri.authority(), iri_parsed.authority());
    assert_eq!(
      iri_from_uri.authority().map(|a| a.userinfo()),
      iri_parsed.authority().map(|a| a.userinfo())
    );
    assert_eq!(
      iri_from_uri.authority().map(|a| a.host()),
      iri_parsed.authority().map(|a| a.host())
    );
    assert_eq!(
      iri_from_uri.authority().map(|a| a.host_str()),
      iri_parsed.authority().map(|a| a.host_str())
    );
    assert_eq!(
      iri_from_uri.authority().map(|a| a.port_str()),
      iri_parsed.authority().map(|a| a.port_str())
    );
    assert_eq!(iri_from_uri.path(), iri_parsed.path());
    assert_eq!(iri_from_uri.query(), iri_parsed.query());
    assert_eq!(iri_from_uri.fragment(), iri_parsed.fragment());
  }

  for s in [
    "",
    "/",
    "//u@host:80/p?q#f",
    "//[::1]/p",
    "/a/b?q#f",
    "./rel:seg",
    "?q",
    "#f",
    "http://example.com/",
  ] {
    let uref = uri_proto::UriRef::parse(s).unwrap();
    let iref_from = IriRef::from(uref);
    let iref_parsed = IriRef::parse(s).unwrap();
    assert_eq!(iref_from, iref_parsed);
    assert!(iref_from.is_ascii());
    assert_eq!(iref_from.is_relative(), iref_parsed.is_relative());
    assert_eq!(iref_from.scheme(), iref_parsed.scheme());
    assert_eq!(iref_from.authority(), iref_parsed.authority());
    assert_eq!(
      iref_from.authority().map(|a| a.host()),
      iref_parsed.authority().map(|a| a.host())
    );
    assert_eq!(iref_from.path(), iref_parsed.path());
    assert_eq!(iref_from.query(), iref_parsed.query());
    assert_eq!(iref_from.fragment(), iref_parsed.fragment());
  }

  for s in [
    "u:p@example.com:443",
    "192.0.2.1:80",
    "[::1]:8080",
    "[v1.a]:",
    "",
  ] {
    let auth = uri_proto::Authority::parse(s).unwrap();
    let iauth_from = IriAuthority::from(auth);
    let iauth_parsed = IriAuthority::parse(s).unwrap();
    assert_eq!(iauth_from, iauth_parsed);
    assert!(iauth_from.is_ascii());
    assert_eq!(iauth_from.userinfo(), iauth_parsed.userinfo());
    assert_eq!(iauth_from.host(), iauth_parsed.host());
    assert_eq!(iauth_from.host_str(), iauth_parsed.host_str());
    assert_eq!(iauth_from.port_str(), iauth_parsed.port_str());
    assert_eq!(IriHost::from(auth.host()), iauth_parsed.host());
  }
}

#[test]
fn has_bidi_format_chars_detects_all_twelve_controls() {
  let ascii = Iri::parse("http://example.com/%E2%80%AE").unwrap();
  assert!(ascii.is_ascii());
  assert!(!ascii.has_bidi_format_chars());

  let clean_utf8 = Iri::parse("http://東京.jp/résumé").unwrap();
  assert!(!clean_utf8.is_ascii());
  assert!(!clean_utf8.has_bidi_format_chars());
  assert!(!clean_utf8.authority().unwrap().has_bidi_format_chars());

  let bidi_inputs = [
    "http://example.com/\u{061C}",
    "http://example.com/\u{200E}",
    "http://example.com/\u{200F}",
    "http://example.com/\u{202A}",
    "http://example.com/\u{202B}",
    "http://example.com/\u{202C}",
    "http://example.com/\u{202D}",
    "http://example.com/\u{202E}",
    "http://example.com/\u{2066}",
    "http://example.com/\u{2067}",
    "http://example.com/\u{2068}",
    "http://example.com/\u{2069}",
  ];
  for s in bidi_inputs {
    let iri = Iri::parse(s).unwrap();
    assert!(iri.has_bidi_format_chars(), "missed bidi in {s:?}");
    assert!(iri.as_ref_iri().has_bidi_format_chars());
  }

  let bidi_auth = IriAuthority::parse("a\u{202E}b.example").unwrap();
  assert!(bidi_auth.has_bidi_format_chars());
}

#[test]
fn try_from_display_eq_and_port_edge_cases() {
  let iri = Iri::parse("HTTPS://ü@bücher.de:0080/a?q#f").unwrap();
  assert!(iri.scheme_is("https"));
  assert_eq!(
    Rendered::new(format_args!("{iri}")).as_str(),
    "HTTPS://ü@bücher.de:0080/a?q#f"
  );
  let iref: IriRef<'_> = iri.into();
  assert_eq!(iref, iri.as_ref_iri());
  assert_eq!(Iri::try_from(iref), Ok(iri));

  let rel = IriRef::parse("/rel/é").unwrap();
  assert!(rel.is_relative());
  assert!(rel.as_iri().is_none());
  assert!(!rel.scheme_is("http"));
  assert_eq!(
    Iri::try_from(rel),
    Err(IriError::new(IriErrorKind::MissingScheme, 0))
  );

  assert_eq!(IriAuthority::parse("h").unwrap().port(), Ok(None));
  assert_eq!(IriAuthority::parse("h:").unwrap().port(), Ok(None));
  assert_eq!(IriAuthority::parse("h:0").unwrap().port(), Ok(Some(0)));
  assert_eq!(
    IriAuthority::parse("h:0065535").unwrap().port(),
    Ok(Some(65535))
  );
  assert_eq!(
    IriAuthority::parse("h:65536").unwrap().port(),
    Err(PortTooLarge)
  );
  assert_eq!(
    IriAuthority::parse("h:99999999999999999999")
      .unwrap()
      .port(),
    Err(PortTooLarge)
  );

  // IPv6 scoped zone ID is rejected per RFC 3987 §2.2.
  assert_eq!(
    Iri::parse("http://[fe80::1%25eth0]/").unwrap_err(),
    IriError::new(IriErrorKind::IpLiteral, 7)
  );

  // Leading-zero IPv4 octet falls back to RegName per RFC 3986 §3.2.2.
  assert_eq!(
    Iri::parse("http://01.2.3.4/")
      .unwrap()
      .authority()
      .unwrap()
      .host(),
    IriHost::RegName("01.2.3.4")
  );
  assert_eq!(
    Iri::parse("http://1.2.3.4/")
      .unwrap()
      .authority()
      .unwrap()
      .host(),
    IriHost::Ipv4("1.2.3.4")
  );
  assert_eq!(
    Iri::parse("http://256.1.1.1/")
      .unwrap()
      .authority()
      .unwrap()
      .host(),
    IriHost::RegName("256.1.1.1")
  );
}

#[test]
fn authority_error_precedence_and_ip_literal_suffixes() {
  // Leading '[' before '@' in the same authority is invalid userinfo at the '[' offset.
  assert_eq!(
    Iri::parse("http://[::1]@h/").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 7)
  );
  assert_eq!(
    Iri::parse("http://[bad]@h/").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 7)
  );
  assert_eq!(
    Iri::parse("http://[::1]:abc@h/").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 7)
  );
  assert_eq!(
    Iri::parse("http://[v1.a]@h/").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 7)
  );
  assert!(Iri::parse("http://[::1]/@h").is_ok());
  assert_eq!(
    Iri::parse("http://[bad]/@h").unwrap_err(),
    IriError::new(IriErrorKind::IpLiteral, 7)
  );

  // Standalone authority has no '/', '?', or '#' delimiters; '@' anywhere starts userinfo.
  assert_eq!(
    IriAuthority::parse("[::1]@h").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 0)
  );
  assert_eq!(
    IriAuthority::parse("[::1]/x@h").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 0)
  );
  assert_eq!(
    IriAuthority::parse("a/b@h").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 1)
  );
  assert_eq!(
    IriAuthority::parse("a:b/c@h").unwrap_err(),
    IriError::new(IriErrorKind::Userinfo, 3)
  );
  assert_eq!(
    IriAuthority::parse("a:b%2/c@h").unwrap_err(),
    IriError::new(IriErrorKind::Percent, 3)
  );

  // Unexpected non-':' suffix after a closing ']' reports IpLiteral, not Host.
  assert_eq!(
    Iri::parse("http://[::1]x/").unwrap_err(),
    IriError::new(IriErrorKind::IpLiteral, 12)
  );
  assert_eq!(
    Iri::parse("http://[v1.a]x/").unwrap_err(),
    IriError::new(IriErrorKind::IpLiteral, 13)
  );
  assert_eq!(
    Iri::parse("http://u@[::1]x/").unwrap_err(),
    IriError::new(IriErrorKind::IpLiteral, 14)
  );
  assert_eq!(
    Iri::parse("http://u@[v1.a]x/").unwrap_err(),
    IriError::new(IriErrorKind::IpLiteral, 15)
  );
  assert_eq!(
    Iri::parse("http://[::1]:80x/").unwrap_err(),
    IriError::new(IriErrorKind::Port, 15)
  );
  assert_eq!(
    IriAuthority::parse("[::1]/").unwrap_err(),
    IriError::new(IriErrorKind::IpLiteral, 5)
  );
  assert_eq!(
    IriAuthority::parse("[v1.a]x").unwrap_err(),
    IriError::new(IriErrorKind::IpLiteral, 6)
  );
  assert_eq!(
    Iri::parse("http://u@host@other/").unwrap_err(),
    IriError::new(IriErrorKind::Host, 13)
  );
}

#[test]
fn table_b_iri_to_uri_and_uri_to_iri_vectors() {
  // RFC 3987 §3.1 IRI -> URI vectors (Table B)
  let to_uri_cases: [(&str, &str, usize, bool); 6] = [
    (
      "http://résumé.example.org",
      "http://r%C3%A9sum%C3%A9.example.org",
      35,
      false,
    ),
    (
      "http://www.example.org/red%09rosé#red",
      "http://www.example.org/red%09ros%C3%A9#red",
      42,
      false,
    ),
    (
      "http://example.com/\u{10300}\u{10301}\u{10302}",
      "http://example.com/%F0%90%8C%80%F0%90%8C%81%F0%90%8C%82",
      55,
      false,
    ),
    (
      "http://example.com/?p=\u{E000}",
      "http://example.com/?p=%EE%80%80",
      31,
      false,
    ),
    (
      "http://example.com/ascii?a=1#f",
      "http://example.com/ascii?a=1#f",
      30,
      true,
    ),
    (
      "http://ü@bücher.de:8080/päth?q=ö#fß",
      "http://%C3%BC@b%C3%BCcher.de:8080/p%C3%A4th?q=%C3%B6#f%C3%9F",
      60,
      false,
    ),
  ];

  for (input, want, want_len, want_ascii) in to_uri_cases {
    let iri = Iri::parse(input).unwrap();
    assert_eq!(iri.is_ascii(), want_ascii, "{input}");
    assert_eq!(iri.uri_len(), want_len, "{input}");
    assert_eq!(want.len(), want_len, "{input}");
    assert_eq!(iri.as_uri().is_some(), want_ascii, "{input}");
    if want_ascii {
      assert_eq!(iri.as_uri().unwrap().as_str(), want);
    }
    assert_eq!(
      Rendered::new(format_args!("{}", iri.to_uri())).as_str(),
      want,
      "{input}"
    );

    // Exact buffer succeeds; 1 byte short returns BufferTooSmall without mutating out.
    let mut short = [0xAAu8; 64];
    let err = iri.write_uri_into(&mut short[..want_len - 1]).unwrap_err();
    assert_eq!(err.need, want_len);
    assert_eq!(err.have, want_len - 1);
    assert!(short[..want_len - 1].iter().all(|&b| b == 0xAA));

    let mut buf = [0u8; 128];
    let n = iri.write_uri_into(&mut buf).unwrap();
    assert_eq!(n, want_len);
    assert_eq!(&buf[..n], want.as_bytes());

    let mut uri_buf = [0u8; 128];
    let uri = iri.to_uri_into(&mut uri_buf).unwrap();
    assert_eq!(uri.as_str(), want);

    // IriRef parity
    let iref = iri.as_ref_iri();
    assert_eq!(iref.uri_len(), want_len);
    let mut ref_buf = [0u8; 128];
    let uref = iref.to_uri_into(&mut ref_buf).unwrap();
    assert_eq!(uref.as_str(), want);
  }

  // RFC 3987 §3.2 URI -> IRI vectors (Table B)
  let from_uri_cases: [(&str, &str); 14] = [
    (
      "http://www.example.org/D%C3%BCrst",
      "http://www.example.org/Dürst",
    ),
    (
      "http://www.example.org/D%FCrst",
      "http://www.example.org/D%FCrst",
    ),
    (
      "http://xn--99zt52a.example.org/%e2%80%ae",
      "http://xn--99zt52a.example.org/%E2%80%AE",
    ),
    (
      "http://www.example.org/r%E9sum%E9.xml#r%C3%A9sum%C3%A9",
      "http://www.example.org/r%E9sum%E9.xml#résumé",
    ),
    (
      "http://example.com/%F0%90%8C%80%F0%90%8C%81%F0%90%8C%82",
      "http://example.com/\u{10300}\u{10301}\u{10302}",
    ),
    (
      "http://example.com/%7e%41%2f%25%20%7b",
      "http://example.com/~A%2F%25%20%7B",
    ),
    ("http://example.com/%C0%AF..", "http://example.com/%C0%AF.."),
    (
      "http://example.com/%ED%A0%80",
      "http://example.com/%ED%A0%80",
    ),
    ("http://example.com/%C3%C3%A9", "http://example.com/%C3é"),
    (
      "http://example.com/%E0%80%C3%A9",
      "http://example.com/%E0%80é",
    ),
    (
      "http://example.com/%EE%80%80?%EE%80%80#%EE%80%80",
      "http://example.com/%EE%80%80?\u{E000}#%EE%80%80",
    ),
    (
      "http://example.com/%E2%80%8E%E2%81%A6%D8%9C",
      "http://example.com/%E2%80%8E%E2%81%A6%D8%9C",
    ),
    ("http://%31.2.3.4/", "http://1.2.3.4/"),
    (
      "http://example.com/%C2%9F%C2%A0",
      "http://example.com/%C2%9F\u{00A0}",
    ),
  ];

  for (input, want) in from_uri_cases {
    let uri = uri_proto::Uri::parse(input).unwrap();
    let need = Iri::from_uri_len(uri);
    assert_eq!(need, want.len(), "{input}");

    let mut short = [0x55u8; 128];
    let err = Iri::from_uri_into(uri, &mut short[..need - 1]).unwrap_err();
    assert_eq!(err.need, need);
    assert_eq!(err.have, need - 1);
    assert!(short[..need - 1].iter().all(|&b| b == 0x55));

    let mut buf = [0u8; 128];
    let iri = Iri::from_uri_into(uri, &mut buf).unwrap();
    assert_eq!(iri.as_str(), want, "{input}");
    assert!(!iri.has_bidi_format_chars(), "{input}");

    // Verify zero-reparse offsets match a fresh full `Iri::parse`.
    let reparsed = Iri::parse(iri.as_str()).unwrap();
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

    if input == "http://%31.2.3.4/" {
      assert_eq!(iri.authority().unwrap().host(), IriHost::Ipv4("1.2.3.4"));
    }
  }

  // Relative UriRef -> IriRef conversion
  let uref =
    uri_proto::UriRef::parse("//%C3%BC@r%C3%A9sum%C3%A9.org:80/p%C3%A4th?%EE%80%80#%C3%B6")
      .unwrap();
  let mut buf = [0u8; 128];
  let iref = IriRef::from_uri_into(uref, &mut buf).unwrap();
  assert_eq!(iref.as_str(), "//ü@résumé.org:80/päth?\u{E000}#ö");
  assert!(iref.is_relative());
  assert_eq!(iref.authority().unwrap().userinfo(), Some("ü"));
  assert_eq!(
    iref.authority().unwrap().host(),
    IriHost::RegName("résumé.org")
  );
  assert_eq!(iref.authority().unwrap().port(), Ok(Some(80)));
  assert_eq!(iref.path(), "/päth");
  assert_eq!(iref.query(), Some("\u{E000}"));
  assert_eq!(iref.fragment(), Some("ö"));
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn heap_uri_and_iri_conversion_helpers() {
  use std::borrow::Cow;

  let ascii = Iri::parse("http://example.com/ascii?a=1#f").unwrap();
  assert!(matches!(ascii.to_uri_cow(), Cow::Borrowed(s) if s == ascii.as_str()));
  assert_eq!(ascii.to_uri_string(), ascii.as_str());

  let utf8 = Iri::parse("http://résumé.example.org/Dürst").unwrap();
  assert!(matches!(
    utf8.to_uri_cow(),
    Cow::Owned(ref s) if s == "http://r%C3%A9sum%C3%A9.example.org/D%C3%BCrst"
  ));
  assert_eq!(
    utf8.to_uri_string(),
    "http://r%C3%A9sum%C3%A9.example.org/D%C3%BCrst"
  );

  let u_plain = uri_proto::Uri::parse("http://example.com/a").unwrap();
  assert!(matches!(Iri::from_uri_cow(u_plain), Cow::Borrowed(s) if s == u_plain.as_str()));

  let u_unchanged = uri_proto::Uri::parse("http://example.com/%2F%E2%80%AE").unwrap();
  assert!(matches!(
    Iri::from_uri_cow(u_unchanged),
    Cow::Borrowed(s) if s == u_unchanged.as_str()
  ));

  let u_lower_hex = uri_proto::Uri::parse("http://example.com/%2f").unwrap();
  assert!(matches!(
    Iri::from_uri_cow(u_lower_hex),
    Cow::Owned(ref s) if s == "http://example.com/%2F"
  ));

  let u_utf8 = uri_proto::Uri::parse("http://www.example.org/D%C3%BCrst").unwrap();
  assert!(matches!(
    Iri::from_uri_cow(u_utf8),
    Cow::Owned(ref s) if s == "http://www.example.org/Dürst"
  ));
  assert_eq!(Iri::from_uri_string(u_utf8), "http://www.example.org/Dürst");

  let ur_utf8 = uri_proto::UriRef::parse("/D%C3%BCrst?%EE%80%80").unwrap();
  assert_eq!(IriRef::from_uri_string(ur_utf8), "/Dürst?\u{E000}");
  assert!(matches!(
    IriRef::from_uri_cow(ur_utf8),
    Cow::Owned(ref s) if s == "/Dürst?\u{E000}"
  ));
}

#[test]
fn table_c_iri_reference_resolution_vectors() {
  use crate::error::ResolveError;

  let ok_cases: [(&str, &str, &str); 7] = [
    (
      "http://résumé.example.org/b/c/d;p?q",
      "g/é",
      "http://résumé.example.org/b/c/g/é",
    ),
    (
      "http://résumé.example.org/α/β/γ",
      "../δ",
      "http://résumé.example.org/α/δ",
    ),
    (
      "http://résumé.example.org/α/β",
      "//東京.jp/パス/../ア",
      "http://東京.jp/ア",
    ),
    ("s:é", "//ü/.//x", "s://ü//x"),
    ("http://a/é/ü", "%2e%2e/ö", "http://a/é/%2e%2e/ö"),
    ("http://é", "g", "http://é/g"),
    ("http://a/b?q=\u{E000}#é", "", "http://a/b?q=\u{E000}"),
  ];

  for (base_s, ref_s, want) in ok_cases {
    let base = Iri::parse(base_s).unwrap();
    let reference = IriRef::parse(ref_s).unwrap();
    let max_len = base.resolved_max_len(reference);
    assert!(max_len >= want.len(), "{base_s} + {ref_s}");

    // Short buffer returns BufferTooSmall without mutating out.
    let mut short = [0xCCu8; 256];
    let err = base
      .resolve_into(reference, &mut short[..max_len - 1])
      .unwrap_err();
    assert_eq!(
      err,
      ResolveError::BufferTooSmall(crate::BufferTooSmall {
        need: max_len,
        have: max_len - 1,
      })
    );
    assert!(short[..max_len - 1].iter().all(|&b| b == 0xCC));

    let mut buf = [0u8; 256];
    let resolved = base.resolve_into(reference, &mut buf[..max_len]).unwrap();
    assert_eq!(resolved.as_str(), want, "{base_s} + {ref_s}");

    let reparsed = Iri::parse(resolved.as_str()).unwrap();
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
  }

  // AuthoritylessDoubleSlash takes precedence over BufferTooSmall, even with empty out.
  for (base_s, ref_s) in [("http://a/b", "x:/.//é"), ("s:é/ü", "..//ö")] {
    let base = Iri::parse(base_s).unwrap();
    let reference = IriRef::parse(ref_s).unwrap();
    let mut empty = [];
    assert_eq!(
      base.resolve_into(reference, &mut empty).unwrap_err(),
      ResolveError::AuthoritylessDoubleSlash,
      "{base_s} + {ref_s}"
    );
    let mut untouched = [0x77u8; 64];
    assert_eq!(
      base.resolve_into(reference, &mut untouched).unwrap_err(),
      ResolveError::AuthoritylessDoubleSlash
    );
    assert!(untouched.iter().all(|&b| b == 0x77));
  }

  // Popping all non-ASCII segments restores `is_ascii() == true`.
  let base = Iri::parse("http://example.com/é/ü").unwrap();
  let reference = IriRef::parse("../../ascii").unwrap();
  let mut buf = [0u8; 64];
  let resolved = base.resolve_into(reference, &mut buf).unwrap();
  assert_eq!(resolved.as_str(), "http://example.com/ascii");
  assert!(resolved.is_ascii());
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn heap_resolve_to_string() {
  use crate::error::ResolveError;

  let base = Iri::parse("http://résumé.example.org/α/β/γ").unwrap();
  let reference = IriRef::parse("../δ?q=\u{E000}#f").unwrap();
  assert_eq!(
    base.resolve_to_string(reference),
    Ok(std::string::String::from(
      "http://résumé.example.org/α/δ?q=\u{E000}#f"
    ))
  );

  let base2 = Iri::parse("http://a/b").unwrap();
  let bad = IriRef::parse("x:/.//é").unwrap();
  assert_eq!(
    base2.resolve_to_string(bad),
    Err(ResolveError::AuthoritylessDoubleSlash)
  );

  // Relative merge producing authorityless `//` fails before allocating.
  let base3 = Iri::parse("s:/.//tail").unwrap();
  let rel_bad = IriRef::parse("g").unwrap();
  assert_eq!(
    base3.resolve_to_string(rel_bad),
    Err(ResolveError::AuthoritylessDoubleSlash)
  );

  // Distinct lifetimes + long ASCII authority on non-ASCII base.
  let mut long_base = std::string::String::from("s://");
  for _ in 0..256 {
    long_base.push('a');
  }
  long_base.push_str("/é");
  let base_owned = Iri::parse(&long_base).unwrap();
  let ref_owned = std::string::String::from("g");
  let reference = IriRef::parse(&ref_owned).unwrap();
  assert_eq!(
    base_owned.resolved_max_len(reference),
    long_base.len() + ref_owned.len()
  );
  let resolved = base_owned.resolve_to_string(reference).unwrap();
  assert!(resolved.ends_with("/g"));
  assert_eq!(resolved.len(), 4 + 256 + 2);
}

#[test]
fn table_d_normalize_and_eq_normalized_vectors() {
  use crate::error::NormalizeError;

  let norm_cases: [(NormalizeMode, &str, &str); 9] = [
    (
      NormalizeMode::Syntax,
      "eXAMPLE://a/./b/../b/%63/%7bfoo%7d/ros%C3%A9",
      "example://a/b/c/%7Bfoo%7D/rosé",
    ),
    (
      NormalizeMode::Syntax,
      "HTTP://www.EXAMPLE.com/",
      "http://www.example.com/",
    ),
    (
      NormalizeMode::Syntax,
      "http://résumé.EXAMPLE.org/",
      "http://résumé.EXAMPLE.org/",
    ),
    (
      NormalizeMode::Syntax,
      "http://r%c3%a9sum%C3%A9.EXAMPLE.org/",
      "http://résumé.EXAMPLE.org/",
    ),
    (
      NormalizeMode::Scheme,
      "HTTP://résumé.example.org:0080",
      "http://résumé.example.org/",
    ),
    (NormalizeMode::Scheme, "foo://東京.jp:", "foo://東京.jp/"),
    (
      NormalizeMode::Syntax,
      "http://example.org/?\u{E000}&b=%EE%80%80",
      "http://example.org/?\u{E000}&b=%EE%80%80",
    ),
    (
      NormalizeMode::Syntax,
      "http://example.org/%e2%80%ae/%e2%81%a6",
      "http://example.org/%E2%80%AE/%E2%81%A6",
    ),
    (
      NormalizeMode::Syntax,
      "http://%31%32%37%2e%30%2e%30%2e%31/",
      "http://127.0.0.1/",
    ),
  ];

  for (mode, input, want) in norm_cases {
    let iri = Iri::parse(input).unwrap();
    let max_len = iri.normalized_max_len(mode);
    assert!(max_len >= want.len(), "{input}");

    let mut short = [0xDDu8; 256];
    let err = iri
      .normalize_into(mode, &mut short[..max_len - 1])
      .unwrap_err();
    assert_eq!(
      err,
      NormalizeError::BufferTooSmall(crate::BufferTooSmall {
        need: max_len,
        have: max_len - 1,
      })
    );
    assert!(short[..max_len - 1].iter().all(|&b| b == 0xDD));

    let mut buf = [0u8; 256];
    let normalized = iri.normalize_into(mode, &mut buf[..max_len]).unwrap();
    assert_eq!(normalized.as_str(), want, "{input}");

    let reparsed = Iri::parse(normalized.as_str()).unwrap();
    assert_eq!(normalized.scheme(), reparsed.scheme());
    assert_eq!(normalized.authority(), reparsed.authority());
    assert_eq!(
      normalized.authority().map(|a| a.host()),
      reparsed.authority().map(|a| a.host())
    );
    assert_eq!(normalized.path(), reparsed.path());
    assert_eq!(normalized.query(), reparsed.query());
    assert_eq!(normalized.fragment(), reparsed.fragment());
    assert_eq!(normalized.is_ascii(), reparsed.is_ascii());

    if input == "http://%31%32%37%2e%30%2e%30%2e%31/" {
      assert_eq!(
        normalized.authority().unwrap().host(),
        IriHost::Ipv4("127.0.0.1")
      );
    }
  }

  // AuthoritylessDoubleSlash takes precedence over BufferTooSmall, even with empty out.
  let bad = Iri::parse("s:/%2e//é").unwrap();
  let mut empty = [];
  assert_eq!(
    bad
      .normalize_into(NormalizeMode::Syntax, &mut empty)
      .unwrap_err(),
    NormalizeError::AuthoritylessDoubleSlash
  );

  // Table D eq_normalized vectors
  let eq_cases: [(NormalizeMode, &str, &str, bool); 9] = [
    (
      NormalizeMode::Syntax,
      "example://a/b/c/%7Bfoo%7D/rosé",
      "eXAMPLE://a/./b/../b/%63/%7bfoo%7d/ros%C3%A9",
      true,
    ),
    (
      NormalizeMode::Syntax,
      "http://résumé.EXAMPLE.org/",
      "http://r%c3%a9sum%C3%A9.EXAMPLE.org/",
      true,
    ),
    (
      NormalizeMode::Syntax,
      "http://résumé.EXAMPLE.org/",
      "http://résumé.example.org/",
      false,
    ),
    (
      NormalizeMode::Scheme,
      "http://résumé.example.org:0080",
      "HTTP://r%C3%A9sum%c3%a9.example.org:/",
      true,
    ),
    (
      NormalizeMode::Syntax,
      "http://example.org/?\u{E000}",
      "http://example.org/?%EE%80%80",
      false,
    ),
    (
      NormalizeMode::Syntax,
      "http://example.org/\u{202E}",
      "http://example.org/%E2%80%AE",
      false,
    ),
    (
      NormalizeMode::Syntax,
      "http://example.org/%e2%80%ae",
      "http://example.org/%E2%80%AE",
      true,
    ),
    (NormalizeMode::Syntax, "s:/.//é", "s:/b/..//%c3%a9", true),
    (NormalizeMode::Syntax, "s:/.//é", "s://é", false),
  ];

  for (mode, a_s, b_s, want) in eq_cases {
    let a = Iri::parse(a_s).unwrap();
    let b = Iri::parse(b_s).unwrap();
    assert_eq!(a.eq_normalized(&b, mode), want, "{a_s} vs {b_s}");
    assert_eq!(b.eq_normalized(&a, mode), want, "{b_s} vs {a_s}");
    assert!(a.eq_normalized(&a, mode));
    assert!(b.eq_normalized(&b, mode));
  }

  // IPv6 & IPvFuture lowercasing + default ports (https/ws/wss).
  let v6 = Iri::parse("HTTPS://[2001:DB8::ABCD]:0443").unwrap();
  let mut buf = [0u8; 64];
  let n6 = v6.normalize_into(NormalizeMode::Scheme, &mut buf).unwrap();
  assert_eq!(n6.as_str(), "https://[2001:db8::abcd]/");
  assert_eq!(
    n6.authority().unwrap().host(),
    IriHost::Ipv6("2001:db8::abcd")
  );
  assert!(v6.eq_normalized(&n6, NormalizeMode::Scheme));

  let ws = Iri::parse("WS://example.com:80").unwrap();
  let wss = Iri::parse("WSS://example.com:443").unwrap();
  assert_eq!(
    ws.normalize_into(NormalizeMode::Scheme, &mut buf)
      .unwrap()
      .as_str(),
    "ws://example.com/"
  );
  assert_eq!(
    wss
      .normalize_into(NormalizeMode::Scheme, &mut buf)
      .unwrap()
      .as_str(),
    "wss://example.com/"
  );
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn heap_normalize_to_string() {
  use crate::error::NormalizeError;

  let iri = Iri::parse("HTTP://résumé.example.org:0080/a/../%62").unwrap();
  assert_eq!(
    iri.normalize_to_string(NormalizeMode::Scheme),
    Ok(std::string::String::from("http://résumé.example.org/b"))
  );

  let bad = Iri::parse("s:/%2e//é").unwrap();
  assert_eq!(
    bad.normalize_to_string(NormalizeMode::Syntax),
    Err(NormalizeError::AuthoritylessDoubleSlash)
  );
  assert_eq!(
    bad.normalize_to_string(NormalizeMode::Scheme),
    Err(NormalizeError::AuthoritylessDoubleSlash)
  );

  // Scheme-mode sizing on empty authoritative path with non-ASCII query adds 1 byte.
  let empty_path_non_ascii = Iri::parse("http://example.com?q=é").unwrap();
  assert_eq!(
    empty_path_non_ascii.normalized_max_len(NormalizeMode::Scheme),
    empty_path_non_ascii.as_str().len() + 1
  );
  assert_eq!(
    empty_path_non_ascii.normalized_max_len(NormalizeMode::Syntax),
    empty_path_non_ascii.as_str().len()
  );
  assert_eq!(
    empty_path_non_ascii.normalize_to_string(NormalizeMode::Scheme),
    Ok(std::string::String::from("http://example.com/?q=é"))
  );
}

#[cfg(feature = "cower")]
mod cower_tests {
  use super::*;

  struct InlinePolicy<const N: usize>;

  struct InlineString<const N: usize> {
    buf: [u8; N],
    len: usize,
  }

  impl<const N: usize> Default for InlineString<N> {
    fn default() -> Self {
      Self {
        buf: [0u8; N],
        len: 0,
      }
    }
  }

  impl<const N: usize> core::borrow::Borrow<str> for InlineString<N> {
    fn borrow(&self) -> &str {
      self
        .buf
        .get(..self.len)
        .and_then(|bytes| core::str::from_utf8(bytes).ok())
        .unwrap_or("")
    }
  }

  impl<const N: usize> core::fmt::Write for InlineString<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
      let bytes = s.as_bytes();
      let tail = self.buf.get_mut(self.len..).ok_or(core::fmt::Error)?;
      let (dst, _) = tail
        .split_at_mut_checked(bytes.len())
        .ok_or(core::fmt::Error)?;
      dst.copy_from_slice(bytes);
      self.len = self.len.saturating_add(bytes.len());
      Ok(())
    }
  }

  impl<const N: usize> cower::ToOwned<InlinePolicy<N>> for str {
    type Owned = InlineString<N>;
    type Storage<'a> = cower::CowRepr<'a, Self, InlinePolicy<N>>;
  }

  #[test]
  fn try_to_uri_cower_borrows_ascii_even_past_capacity_and_maps_utf8() {
    let ascii = "https://example.com/very/long/ascii/path?a=1#frag";
    let iri = Iri::parse(ascii).unwrap();
    let cow = iri
      .try_to_uri_cower::<InlinePolicy<4>>()
      .expect("ASCII IRI borrows without touching InlinePolicy");
    assert!(cow.is_borrowed());
    assert_eq!(cow.as_ref(), ascii);
    assert_eq!(cow.as_ref().as_ptr(), ascii.as_ptr());

    let iri_ref = IriRef::parse("/ascii/only/reference").unwrap();
    let ref_cow = iri_ref
      .try_to_uri_cower::<InlinePolicy<4>>()
      .expect("ASCII IriRef borrows");
    assert!(ref_cow.is_borrowed());
    assert_eq!(ref_cow.as_ref().as_ptr(), iri_ref.as_str().as_ptr());

    let utf8 = Iri::parse("http://résumé.example.org").unwrap();
    let exact = utf8
      .try_to_uri_cower::<InlinePolicy<35>>()
      .expect("exact 35-byte capacity succeeds");
    assert!(exact.is_owned());
    assert_eq!(exact.as_ref(), "http://r%C3%A9sum%C3%A9.example.org");

    assert_eq!(
      utf8.try_to_uri_cower::<InlinePolicy<34>>().err(),
      Some(core::fmt::Error)
    );

    let utf8_ref = IriRef::parse("/パス?p=\u{E000}#é").unwrap();
    let mapped_ref = utf8_ref
      .try_to_uri_cower::<InlinePolicy<64>>()
      .expect("fits 64 bytes");
    assert!(mapped_ref.is_owned());
    assert_eq!(
      mapped_ref.as_ref(),
      "/%E3%83%91%E3%82%B9?p=%EE%80%80#%C3%A9"
    );
  }

  #[test]
  fn try_from_uri_cower_borrows_unchanged_and_converts_utf8() {
    let unchanged = "http://example.com/a%2Fb?k=%E2%80%AE#f";
    let uri = uri_proto::Uri::parse(unchanged).unwrap();
    let cow =
      Iri::try_from_uri_cower::<InlinePolicy<4>>(uri).expect("unchanged URI borrows past capacity");
    assert!(cow.is_borrowed());
    assert_eq!(cow.as_ref(), unchanged);
    assert_eq!(cow.as_ref().as_ptr(), unchanged.as_ptr());

    let uref = uri_proto::UriRef::parse("/plain/path").unwrap();
    let rcow = IriRef::try_from_uri_cower::<InlinePolicy<2>>(uref).expect("borrows");
    assert!(rcow.is_borrowed());
    assert_eq!(rcow.as_ref().as_ptr(), uref.as_str().as_ptr());

    let encoded = uri_proto::Uri::parse(
      "http://u%C3%BC@b%C3%BCcher.de:8080/D%C3%BCrst/%EE%80%80?p=%EE%80%80#%E2%80%AE",
    )
    .unwrap();
    let converted = Iri::try_from_uri_cower::<InlinePolicy<96>>(encoded).expect("fits 96 bytes");
    assert!(converted.is_owned());
    assert_eq!(
      converted.as_ref(),
      "http://uü@bücher.de:8080/Dürst/%EE%80%80?p=\u{E000}#%E2%80%AE"
    );

    // Lowercase hex on a kept bidi sequence forces owned uppercase output.
    let bidi = uri_proto::Uri::parse("http://example.com/%e2%80%ae").unwrap();
    let bidi_cow = Iri::try_from_uri_cower::<InlinePolicy<64>>(bidi).expect("fits");
    assert!(bidi_cow.is_owned());
    assert_eq!(bidi_cow.as_ref(), "http://example.com/%E2%80%AE");

    // Overflow returns core::fmt::Error.
    let short = uri_proto::Uri::parse("http://www.example.org/D%C3%BCrst").unwrap();
    assert_eq!(
      Iri::try_from_uri_cower::<InlinePolicy<16>>(short).err(),
      Some(core::fmt::Error)
    );
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[test]
  fn heap_cower_methods_support_default_and_immutable_policies() {
    use crate::error::NormalizeError;

    struct ImmutableStrPolicy;

    struct ImmutableStr(std::boxed::Box<str>);

    impl From<std::string::String> for ImmutableStr {
      fn from(s: std::string::String) -> Self {
        Self(s.into_boxed_str())
      }
    }

    impl core::borrow::Borrow<str> for ImmutableStr {
      fn borrow(&self) -> &str {
        &self.0
      }
    }

    impl cower::ToOwned<ImmutableStrPolicy> for str {
      type Owned = ImmutableStr;
      type Storage<'a> = cower::CowRepr<'a, Self, ImmutableStrPolicy>;
    }

    // to_uri_cower (DefaultPolicy + ImmutableStrPolicy)
    let ascii = Iri::parse("http://example.com/a").unwrap();
    let b: cower::Cow<'_, str> = ascii.to_uri_cower();
    assert!(b.is_borrowed());
    assert_eq!(b.as_ref().as_ptr(), ascii.as_str().as_ptr());

    let non_ascii = Iri::parse("http://résumé.example.org").unwrap();
    let o: cower::Cow<'_, str> = non_ascii.to_uri_cower();
    assert!(o.is_owned());
    assert_eq!(o.as_ref(), "http://r%C3%A9sum%C3%A9.example.org");

    let imm = non_ascii.to_uri_cower::<ImmutableStrPolicy>();
    assert!(imm.is_owned());
    assert_eq!(imm.as_ref(), "http://r%C3%A9sum%C3%A9.example.org");

    let rref = IriRef::parse("/café").unwrap();
    let ref_imm = rref.to_uri_cower::<ImmutableStrPolicy>();
    assert!(ref_imm.is_owned());
    assert_eq!(ref_imm.as_ref(), "/caf%C3%A9");

    // from_uri_cower
    let unchanged_uri = uri_proto::Uri::parse("http://example.com/ok").unwrap();
    let ub: cower::Cow<'_, str> = Iri::from_uri_cower(unchanged_uri);
    assert!(ub.is_borrowed());
    assert_eq!(ub.as_ref().as_ptr(), unchanged_uri.as_str().as_ptr());

    let utf8_uri = uri_proto::Uri::parse("http://www.example.org/D%C3%BCrst").unwrap();
    let uo = Iri::from_uri_cower::<ImmutableStrPolicy>(utf8_uri);
    assert!(uo.is_owned());
    assert_eq!(uo.as_ref(), "http://www.example.org/Dürst");

    let uref = uri_proto::UriRef::parse("/%F0%90%8C%80").unwrap();
    let uro: cower::Cow<'_, str> = IriRef::from_uri_cower(uref);
    assert!(uro.is_owned());
    assert_eq!(uro.as_ref(), "/𐌀");

    // normalize_to_cower: borrowed fast-path vs owned vs AuthoritylessDoubleSlash
    let norm_non_ascii_host = Iri::parse("http://résumé.EXAMPLE.org/a/b?q=\u{E000}#f").unwrap();
    let nb: cower::Cow<'_, str> = norm_non_ascii_host
      .normalize_to_cower(NormalizeMode::Syntax)
      .unwrap();
    assert!(nb.is_borrowed());
    assert_eq!(nb.as_ref().as_ptr(), norm_non_ascii_host.as_str().as_ptr());

    let empty_path = Iri::parse("http://résumé.example.org").unwrap();
    let ep_syn: cower::Cow<'_, str> = empty_path
      .normalize_to_cower(NormalizeMode::Syntax)
      .unwrap();
    assert!(ep_syn.is_borrowed());
    let ep_sch: cower::Cow<'_, str> = empty_path
      .normalize_to_cower(NormalizeMode::Scheme)
      .unwrap();
    assert!(ep_sch.is_owned());
    assert_eq!(ep_sch.as_ref(), "http://résumé.example.org/");

    let upper_ascii = Iri::parse("HTTP://EXAMPLE.COM:0080/a/../%62?k=%2f").unwrap();
    let u_norm = upper_ascii
      .normalize_to_cower::<ImmutableStrPolicy>(NormalizeMode::Scheme)
      .unwrap();
    assert!(u_norm.is_owned());
    assert_eq!(u_norm.as_ref(), "http://example.com/b?k=%2F");

    let upper_v6 = Iri::parse("http://[2001:DB8::1]/").unwrap();
    let v6_norm: cower::Cow<'_, str> = upper_v6.normalize_to_cower(NormalizeMode::Syntax).unwrap();
    assert!(v6_norm.is_owned());
    assert_eq!(v6_norm.as_ref(), "http://[2001:db8::1]/");

    let lower_v6 = Iri::parse("http://[2001:db8::1]/").unwrap();
    let v6_b: cower::Cow<'_, str> = lower_v6.normalize_to_cower(NormalizeMode::Scheme).unwrap();
    assert!(v6_b.is_borrowed());
    assert_eq!(v6_b.as_ref().as_ptr(), lower_v6.as_str().as_ptr());

    let bad_pct = Iri::parse("s:/%2e//é").unwrap();
    assert_eq!(
      bad_pct
        .normalize_to_cower::<cower::DefaultPolicy>(NormalizeMode::Syntax)
        .err(),
      Some(NormalizeError::AuthoritylessDoubleSlash)
    );
    let bad_dot = Iri::parse("s:/.//é").unwrap();
    assert_eq!(
      bad_dot
        .normalize_to_cower::<ImmutableStrPolicy>(NormalizeMode::Scheme)
        .err(),
      Some(NormalizeError::AuthoritylessDoubleSlash)
    );
  }
}
