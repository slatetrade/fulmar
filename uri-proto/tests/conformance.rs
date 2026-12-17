//! Conformance vectors for §6.1, §6.2, §6.5, and F2 item 5 using public API only.

use uri_proto::{
  Authority, BufferTooSmall, Host, PortTooLarge, Uri, UriErrorKind, UriRef, pct, validate,
};

#[derive(Debug, Copy, Clone, Eq, PartialEq)]
enum ExpectedHost<'a> {
  RegName(&'a str),
  Ipv4(&'a str),
  Ipv6(&'a str),
  IpvFuture(&'a str),
}

fn check_host(got: Host<'_>, want: ExpectedHost<'_>, ctx: &str) {
  let ok = match (got, want) {
    (Host::RegName(g), ExpectedHost::RegName(w))
    | (Host::Ipv4(g), ExpectedHost::Ipv4(w))
    | (Host::Ipv6(g), ExpectedHost::Ipv6(w))
    | (Host::IpvFuture(g), ExpectedHost::IpvFuture(w)) => g == w,
    _ => false,
  };
  assert!(ok, "{ctx}: host mismatch: got {got:?}, want {want:?}");
}

#[derive(Debug, Copy, Clone)]
struct UriRow<'a> {
  input: &'a str,
  scheme: &'a str,
  authority: Option<&'a str>,
  host: Option<ExpectedHost<'a>>,
  host_str: Option<&'a str>,
  port_str: Option<&'a str>,
  path: &'a str,
  query: Option<&'a str>,
  fragment: Option<&'a str>,
}

fn assert_uri_row(row: UriRow<'_>) {
  let u = Uri::parse(row.input).unwrap_or_else(|e| panic!("failed to parse {:?}: {e}", row.input));
  assert_eq!(u.as_str(), row.input);
  assert_eq!(u.scheme(), row.scheme, "{:?}", row.input);
  assert!(u.scheme_is(row.scheme), "{:?}", row.input);
  match (u.authority(), row.authority) {
    (Some(a), Some(want_auth)) => {
      assert_eq!(a.as_str(), want_auth, "{:?}", row.input);
      if let Some(want_host) = row.host {
        check_host(a.host(), want_host, row.input);
      }
      if let Some(want_host_str) = row.host_str {
        assert_eq!(a.host_str(), want_host_str, "{:?}", row.input);
      }
      assert_eq!(a.port_str(), row.port_str, "{:?}", row.input);
    }
    (None, None) => {}
    (got, want) => panic!(
      "{:?}: authority presence mismatch: got {got:?}, want {want:?}",
      row.input
    ),
  }
  assert_eq!(u.path(), row.path, "{:?}", row.input);
  assert_eq!(u.query(), row.query, "{:?}", row.input);
  assert_eq!(u.fragment(), row.fragment, "{:?}", row.input);

  // UriRef::parse agrees on every valid Uri.
  let ur = UriRef::parse(row.input).unwrap_or_else(|e| panic!("UriRef {:?}: {e}", row.input));
  assert!(!ur.is_relative());
  assert_eq!(ur.scheme(), Some(row.scheme));
  assert_eq!(ur.path(), row.path);
  assert_eq!(ur.query(), row.query);
  assert_eq!(ur.fragment(), row.fragment);
}

#[test]
fn rfc3986_examples_and_generic_uri_vectors() {
  let rows = [
    UriRow {
      input: "ftp://ftp.is.co.za/rfc/rfc1808.txt",
      scheme: "ftp",
      authority: Some("ftp.is.co.za"),
      host: Some(ExpectedHost::RegName("ftp.is.co.za")),
      host_str: Some("ftp.is.co.za"),
      port_str: None,
      path: "/rfc/rfc1808.txt",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "http://www.ietf.org/rfc/rfc2396.txt",
      scheme: "http",
      authority: Some("www.ietf.org"),
      host: Some(ExpectedHost::RegName("www.ietf.org")),
      host_str: Some("www.ietf.org"),
      port_str: None,
      path: "/rfc/rfc2396.txt",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "ldap://[2001:db8::7]/c=GB?objectClass?one",
      scheme: "ldap",
      authority: Some("[2001:db8::7]"),
      host: Some(ExpectedHost::Ipv6("2001:db8::7")),
      host_str: Some("[2001:db8::7]"),
      port_str: None,
      path: "/c=GB",
      query: Some("objectClass?one"),
      fragment: None,
    },
    UriRow {
      input: "mailto:John.Doe@example.com",
      scheme: "mailto",
      authority: None,
      host: None,
      host_str: None,
      port_str: None,
      path: "John.Doe@example.com",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "news:comp.infosystems.www.servers.unix",
      scheme: "news",
      authority: None,
      host: None,
      host_str: None,
      port_str: None,
      path: "comp.infosystems.www.servers.unix",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "tel:+1-816-555-1212",
      scheme: "tel",
      authority: None,
      host: None,
      host_str: None,
      port_str: None,
      path: "+1-816-555-1212",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "telnet://192.0.2.16:80/",
      scheme: "telnet",
      authority: Some("192.0.2.16:80"),
      host: Some(ExpectedHost::Ipv4("192.0.2.16")),
      host_str: Some("192.0.2.16"),
      port_str: Some("80"),
      path: "/",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "urn:oasis:names:specification:docbook:dtd:xml:4.1.2",
      scheme: "urn",
      authority: None,
      host: None,
      host_str: None,
      port_str: None,
      path: "oasis:names:specification:docbook:dtd:xml:4.1.2",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "foo://example.com:8042/over/there?name=ferret#nose",
      scheme: "foo",
      authority: Some("example.com:8042"),
      host: Some(ExpectedHost::RegName("example.com")),
      host_str: Some("example.com"),
      port_str: Some("8042"),
      path: "/over/there",
      query: Some("name=ferret"),
      fragment: Some("nose"),
    },
    UriRow {
      input: "urn:example:animal:ferret:nose",
      scheme: "urn",
      authority: None,
      host: None,
      host_str: None,
      port_str: None,
      path: "example:animal:ferret:nose",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "mailto:fred@example.com",
      scheme: "mailto",
      authority: None,
      host: None,
      host_str: None,
      port_str: None,
      path: "fred@example.com",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "foo://info.example.com?fred",
      scheme: "foo",
      authority: Some("info.example.com"),
      host: Some(ExpectedHost::RegName("info.example.com")),
      host_str: Some("info.example.com"),
      port_str: None,
      path: "",
      query: Some("fred"),
      fragment: None,
    },
  ];
  for row in rows {
    assert_uri_row(row);
  }
  let telnet = Uri::parse("telnet://192.0.2.16:80/").unwrap();
  assert_eq!(telnet.authority().unwrap().port(), Ok(Some(80)));
}

#[test]
fn authority_host_and_ipv6_vectors() {
  let rows = [
    UriRow {
      input: "http://ex%41mple.com/",
      scheme: "http",
      authority: Some("ex%41mple.com"),
      host: Some(ExpectedHost::RegName("ex%41mple.com")),
      host_str: Some("ex%41mple.com"),
      port_str: None,
      path: "/",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "http://127.0.0.1:3001/",
      scheme: "http",
      authority: Some("127.0.0.1:3001"),
      host: Some(ExpectedHost::Ipv4("127.0.0.1")),
      host_str: Some("127.0.0.1"),
      port_str: Some("3001"),
      path: "/",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "http://[::1]:8080/",
      scheme: "http",
      authority: Some("[::1]:8080"),
      host: Some(ExpectedHost::Ipv6("::1")),
      host_str: Some("[::1]"),
      port_str: Some("8080"),
      path: "/",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "http://[2001:db8::1]/",
      scheme: "http",
      authority: Some("[2001:db8::1]"),
      host: Some(ExpectedHost::Ipv6("2001:db8::1")),
      host_str: Some("[2001:db8::1]"),
      port_str: None,
      path: "/",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "http://[::ffff:192.0.2.128]/",
      scheme: "http",
      authority: Some("[::ffff:192.0.2.128]"),
      host: Some(ExpectedHost::Ipv6("::ffff:192.0.2.128")),
      host_str: Some("[::ffff:192.0.2.128]"),
      port_str: None,
      path: "/",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "http://[v1.fe80::a]/",
      scheme: "http",
      authority: Some("[v1.fe80::a]"),
      host: Some(ExpectedHost::IpvFuture("v1.fe80::a")),
      host_str: Some("[v1.fe80::a]"),
      port_str: None,
      path: "/",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "http://example.com:",
      scheme: "http",
      authority: Some("example.com:"),
      host: Some(ExpectedHost::RegName("example.com")),
      host_str: Some("example.com"),
      port_str: Some(""),
      path: "",
      query: None,
      fragment: None,
    },
    UriRow {
      input: "http://example.com",
      scheme: "http",
      authority: Some("example.com"),
      host: Some(ExpectedHost::RegName("example.com")),
      host_str: Some("example.com"),
      port_str: None,
      path: "",
      query: None,
      fragment: None,
    },
  ];
  for row in rows {
    assert_uri_row(row);
  }
  let empty_port = Uri::parse("http://example.com:").unwrap();
  assert_eq!(empty_port.authority().unwrap().port(), Ok(None));

  for (input, inner) in [
    ("http://[::]/", "::"),
    ("http://[1::]/", "1::"),
    ("http://[1:2:3:4:5:6:7:8]/", "1:2:3:4:5:6:7:8"),
    ("http://[1:2:3:4:5:6:7::]/", "1:2:3:4:5:6:7::"),
    ("http://[::2:3:4:5:6:7:8]/", "::2:3:4:5:6:7:8"),
    ("http://[::192.0.2.128]/", "::192.0.2.128"),
    ("http://[1:2:3:4:5:6:1.2.3.4]/", "1:2:3:4:5:6:1.2.3.4"),
    ("http://[1:2:3:4:5::1.2.3.4]/", "1:2:3:4:5::1.2.3.4"),
  ] {
    let u = Uri::parse(input).unwrap();
    check_host(
      u.authority().unwrap().host(),
      ExpectedHost::Ipv6(inner),
      input,
    );
  }

  let vfut = Uri::parse("http://[V1.x]/").unwrap();
  check_host(
    vfut.authority().unwrap().host(),
    ExpectedHost::IpvFuture("V1.x"),
    "http://[V1.x]/",
  );

  let v6_empty_port = Uri::parse("http://[::1]:/").unwrap();
  let a = v6_empty_port.authority().unwrap();
  check_host(a.host(), ExpectedHost::Ipv6("::1"), "http://[::1]:/");
  assert_eq!(a.port_str(), Some(""));
  assert_eq!(a.port(), Ok(None));

  let v6_leading_zero_port = Uri::parse("http://[::1]:080/").unwrap();
  let a = v6_leading_zero_port.authority().unwrap();
  check_host(a.host(), ExpectedHost::Ipv6("::1"), "http://[::1]:080/");
  assert_eq!(a.port_str(), Some("080"));
  assert_eq!(a.port(), Ok(Some(80)));
}

#[test]
fn dec_octet_and_misc_uri_vectors() {
  for (input, ip) in [
    ("http://1.2.3.4/", "1.2.3.4"),
    ("http://255.255.255.255/", "255.255.255.255"),
    ("http://0.0.0.0/", "0.0.0.0"),
  ] {
    let u = Uri::parse(input).unwrap();
    check_host(u.authority().unwrap().host(), ExpectedHost::Ipv4(ip), input);
  }
  for (input, name) in [
    ("http://01.2.3.4/", "01.2.3.4"),
    ("http://256.1.1.1/", "256.1.1.1"),
    ("http://1.2.3/", "1.2.3"),
    ("http://1.2.3.4.5/", "1.2.3.4.5"),
    ("http://00.0.0.0/", "00.0.0.0"),
    ("http://1.2.3.04/", "1.2.3.04"),
    ("http://1.2.3.4./", "1.2.3.4."),
  ] {
    let u = Uri::parse(input).unwrap();
    check_host(
      u.authority().unwrap().host(),
      ExpectedHost::RegName(name),
      input,
    );
  }

  let u = Uri::parse("http://h/%2f%2F").unwrap();
  assert_eq!(u.path(), "/%2f%2F");

  let file_u = Uri::parse("file:///etc/hosts").unwrap();
  assert_eq!(file_u.authority().unwrap().as_str(), "");
  check_host(
    file_u.authority().unwrap().host(),
    ExpectedHost::RegName(""),
    "file:///etc/hosts",
  );
  assert_eq!(file_u.path(), "/etc/hosts");

  let empty_auth_http = Uri::parse("http:///p").unwrap();
  assert_eq!(empty_auth_http.authority().unwrap().as_str(), "");
  assert_eq!(empty_auth_http.path(), "/p");

  let a_only = Uri::parse("a:").unwrap();
  assert_eq!(a_only.scheme(), "a");
  assert!(a_only.authority().is_none());
  assert_eq!(a_only.path(), "");

  let http_only = Uri::parse("http:").unwrap();
  assert_eq!(http_only.scheme(), "http");
  assert!(http_only.authority().is_none());
  assert_eq!(http_only.path(), "");

  let upper = Uri::parse("HTTP://H/").unwrap();
  assert_eq!(upper.scheme(), "HTTP");
  assert!(upper.scheme_is("http"));
  check_host(
    upper.authority().unwrap().host(),
    ExpectedHost::RegName("H"),
    "HTTP://H/",
  );

  let empty_host_port = Uri::parse("http://:80/").unwrap();
  let a = empty_host_port.authority().unwrap();
  check_host(a.host(), ExpectedHost::RegName(""), "http://:80/");
  assert_eq!(a.port_str(), Some("80"));

  let huge_port = Uri::parse("http://h:99999999999999999999/").unwrap();
  assert_eq!(huge_port.authority().unwrap().port(), Err(PortTooLarge));

  let with_userinfo = Uri::parse("ftp://user:pw@host/").unwrap();
  let a = with_userinfo.authority().unwrap();
  assert_eq!(a.userinfo(), Some("user:pw"));
  check_host(
    a.host(),
    ExpectedHost::RegName("host"),
    "ftp://user:pw@host/",
  );

  let empty_userinfo = Uri::parse("ftp://@host/").unwrap();
  assert_eq!(empty_userinfo.authority().unwrap().userinfo(), Some(""));

  let q_multi = Uri::parse("http://h/?a?b/c").unwrap();
  assert_eq!(q_multi.query(), Some("a?b/c"));

  let empty_qf = Uri::parse("http://h?#").unwrap();
  assert_eq!(empty_qf.path(), "");
  assert_eq!(empty_qf.query(), Some(""));
  assert_eq!(empty_qf.fragment(), Some(""));

  // F2 item 5 positive vectors:
  let f2_1 = Uri::parse("ftp://u@192.0.2.1:21/").unwrap();
  let a1 = f2_1.authority().unwrap();
  assert_eq!(a1.userinfo(), Some("u"));
  check_host(
    a1.host(),
    ExpectedHost::Ipv4("192.0.2.1"),
    "ftp://u@192.0.2.1:21/",
  );
  assert_eq!(a1.port_str(), Some("21"));

  let f2_2 = Uri::parse("ftp://u@[::1]:21/").unwrap();
  check_host(
    f2_2.authority().unwrap().host(),
    ExpectedHost::Ipv6("::1"),
    "ftp://u@[::1]:21/",
  );

  let f2_3 = Uri::parse("ftp://u%41:p%2Fw@h/").unwrap();
  assert_eq!(f2_3.authority().unwrap().userinfo(), Some("u%41:p%2Fw"));

  let f2_4 = Uri::parse("http://h/#a?b/c").unwrap();
  assert_eq!(f2_4.fragment(), Some("a?b/c"));

  let f2_6 = Uri::parse("a1+b-c.d:x").unwrap();
  assert_eq!(f2_6.scheme(), "a1+b-c.d");
  assert_eq!(f2_6.path(), "x");
}

#[test]
fn generic_uri_error_vectors() {
  let cases = [
    ("http://[1:2:3:4:5:6:7:8:9]/", UriErrorKind::IpLiteral, 7),
    ("http://[1::2::3]/", UriErrorKind::IpLiteral, 7),
    ("http://[:::1]/", UriErrorKind::IpLiteral, 7),
    ("http://[1:::2]/", UriErrorKind::IpLiteral, 7),
    ("http://[:1::2]/", UriErrorKind::IpLiteral, 7),
    ("http://[1:2:3:4:5:6:7:]/", UriErrorKind::IpLiteral, 7),
    ("http://[12345::]/", UriErrorKind::IpLiteral, 7),
    (
      "http://[1:2:3:4:5:6:7:1.2.3.4]/",
      UriErrorKind::IpLiteral,
      7,
    ),
    ("http://[1:2:3:4:5:6::1.2.3.4]/", UriErrorKind::IpLiteral, 7),
    ("http://[::1.2.3.4:5]/", UriErrorKind::IpLiteral, 7),
    ("http://[1.2.3.4]/", UriErrorKind::IpLiteral, 7),
    ("http://[::1.02.3.4]/", UriErrorKind::IpLiteral, 7),
    ("http://[::256.1.1.1]/", UriErrorKind::IpLiteral, 7),
    ("http://[fe80::1%25eth0]/", UriErrorKind::IpLiteral, 7),
    ("http://[v1.]/", UriErrorKind::IpLiteral, 7),
    ("http://[v.x]/", UriErrorKind::IpLiteral, 7),
    ("http://[vg.x]/", UriErrorKind::IpLiteral, 7),
    ("http://[::1", UriErrorKind::IpLiteral, 7),
    ("http://[]/", UriErrorKind::IpLiteral, 7),
    ("http://[::1]x/", UriErrorKind::Host, 12),
    // Gate F1: no %XX where production takes none
    ("http://[v1.%41]/", UriErrorKind::IpLiteral, 7),
    ("http://[::%41]/", UriErrorKind::IpLiteral, 7),
    ("http://[::1]:%38%30/", UriErrorKind::Port, 13),
    ("http://u@h:%38%30/", UriErrorKind::Port, 11),
    ("http://h:%38%30/", UriErrorKind::Port, 9),
    // Percent, scheme, authority, path, query, fragment errors
    ("http://h/%", UriErrorKind::Percent, 9),
    ("http://h/a%4", UriErrorKind::Percent, 10),
    ("http://h/?%", UriErrorKind::Percent, 10),
    ("http://h/#%G0", UriErrorKind::Percent, 10),
    ("http", UriErrorKind::Scheme, 4),
    (":", UriErrorKind::Scheme, 0),
    ("1http://x", UriErrorKind::Scheme, 0),
    ("ht%74p://x", UriErrorKind::Scheme, 2),
    ("http://h:8a/", UriErrorKind::Port, 10),
    ("http://h:80:90/", UriErrorKind::Port, 11),
    ("http://h::80/", UriErrorKind::Port, 9),
    ("ftp://us er@host/", UriErrorKind::Userinfo, 8),
    ("ftp://ho st/", UriErrorKind::Host, 8),
    ("ftp://a@b@c/", UriErrorKind::Host, 9),
    ("ftp://a[b]/", UriErrorKind::Host, 7),
    ("http://h/#a#b", UriErrorKind::Fragment, 11),
    ("http://h/?a b", UriErrorKind::Query, 11),
    ("http://h/?a[b]", UriErrorKind::Query, 11),
    ("http://h/é", UriErrorKind::Path, 9),
    ("http://h/\x7f", UriErrorKind::Path, 9),
    ("http://h/a\\b", UriErrorKind::Path, 10),
    ("http://bücher.de/", UriErrorKind::Host, 8),
    // F2 item 5 error row
    ("http://h/a[b]", UriErrorKind::Path, 10),
  ];
  for (input, want_kind, want_at) in cases {
    let err = Uri::parse(input).unwrap_err();
    assert_eq!(
      (err.kind(), err.at()),
      (want_kind, want_at),
      "input {input:?}: got {err:?}"
    );
  }
}

#[test]
fn relative_reference_and_authority_vectors() {
  let empty = UriRef::parse("").unwrap();
  assert!(empty.is_relative());
  assert!(empty.authority().is_none());
  assert_eq!(empty.path(), "");
  assert_eq!(empty.query(), None);
  assert_eq!(empty.fragment(), None);

  let net_empty = UriRef::parse("//").unwrap();
  assert!(net_empty.is_relative());
  let auth = net_empty.authority().unwrap();
  assert_eq!(auth.as_str(), "");
  check_host(auth.host(), ExpectedHost::RegName(""), "//");
  assert_eq!(net_empty.path(), "");

  let net_ex = UriRef::parse("//example.com/p").unwrap();
  assert!(net_ex.is_relative());
  assert_eq!(net_ex.authority().unwrap().as_str(), "example.com");
  assert_eq!(net_ex.path(), "/p");

  let p_qf = UriRef::parse("/p?q#f").unwrap();
  assert!(p_qf.is_relative());
  assert_eq!(p_qf.path(), "/p");
  assert_eq!(p_qf.query(), Some("q"));
  assert_eq!(p_qf.fragment(), Some("f"));

  let dot_colon = UriRef::parse("./p:q").unwrap();
  assert!(dot_colon.is_relative());
  assert_eq!(dot_colon.path(), "./p:q");

  let q_only = UriRef::parse("?").unwrap();
  assert!(q_only.is_relative());
  assert_eq!(q_only.path(), "");
  assert_eq!(q_only.query(), Some(""));

  let f_only = UriRef::parse("#").unwrap();
  assert!(f_only.is_relative());
  assert_eq!(f_only.path(), "");
  assert_eq!(f_only.fragment(), Some(""));

  let rel_g = UriRef::parse("g;x?y#s").unwrap();
  assert!(rel_g.is_relative());
  assert_eq!(rel_g.path(), "g;x");
  assert_eq!(rel_g.query(), Some("y"));
  assert_eq!(rel_g.fragment(), Some("s"));

  let this_that = UriRef::parse("this:that").unwrap();
  assert!(!this_that.is_relative());
  assert_eq!(this_that.scheme(), Some("this"));
  assert_eq!(this_that.path(), "that");

  let dot_this_that = UriRef::parse("./this:that").unwrap();
  assert!(dot_this_that.is_relative());
  assert_eq!(dot_this_that.path(), "./this:that");

  let bare_http = UriRef::parse("http").unwrap();
  assert!(bare_http.is_relative());
  assert_eq!(bare_http.path(), "http");

  for (input, kind, at) in [
    ("#a#b", UriErrorKind::Fragment, 2),
    ("1:a", UriErrorKind::ColonInFirstSegment, 1),
    ("a.b_c:d", UriErrorKind::ColonInFirstSegment, 5),
    ("%41:b", UriErrorKind::ColonInFirstSegment, 3),
    (":", UriErrorKind::ColonInFirstSegment, 0),
    ("ht%74p:x", UriErrorKind::ColonInFirstSegment, 6),
  ] {
    let err = UriRef::parse(input).unwrap_err();
    assert_eq!((err.kind(), err.at()), (kind, at), "{input:?}");
  }

  let e1 = Authority::parse("a/b@c").unwrap_err();
  assert_eq!((e1.kind(), e1.at()), (UriErrorKind::Host, 1));
  let e2 = Authority::parse("a b@c").unwrap_err();
  assert_eq!((e2.kind(), e2.at()), (UriErrorKind::Userinfo, 1));
}

#[test]
fn rfc3986_section_5_4_references_and_targets_parse() {
  assert!(Uri::parse("http://a/b/c/d;p?q").is_ok());

  let pairs = [
    // 5.4.1 Normal Examples (23)
    ("g:h", "g:h"),
    ("g", "http://a/b/c/g"),
    ("./g", "http://a/b/c/g"),
    ("g/", "http://a/b/c/g/"),
    ("/g", "http://a/g"),
    ("//g", "http://g"),
    ("?y", "http://a/b/c/d;p?y"),
    ("g?y", "http://a/b/c/g?y"),
    ("#s", "http://a/b/c/d;p?q#s"),
    ("g#s", "http://a/b/c/g#s"),
    ("g?y#s", "http://a/b/c/g?y#s"),
    (";x", "http://a/b/c/;x"),
    ("g;x", "http://a/b/c/g;x"),
    ("g;x?y#s", "http://a/b/c/g;x?y#s"),
    ("", "http://a/b/c/d;p?q"),
    (".", "http://a/b/c/"),
    ("./", "http://a/b/c/"),
    ("..", "http://a/b/"),
    ("../", "http://a/b/"),
    ("../g", "http://a/b/g"),
    ("../..", "http://a/"),
    ("../../", "http://a/"),
    ("../../g", "http://a/g"),
    // 5.4.2 Abnormal Examples (19)
    ("../../../g", "http://a/g"),
    ("../../../../g", "http://a/g"),
    ("/./g", "http://a/g"),
    ("/../g", "http://a/g"),
    ("g.", "http://a/b/c/g."),
    (".g", "http://a/b/c/.g"),
    ("g..", "http://a/b/c/g.."),
    ("..g", "http://a/b/c/..g"),
    ("./../g", "http://a/b/g"),
    ("./g/.", "http://a/b/c/g/"),
    ("g/./h", "http://a/b/c/g/h"),
    ("g/../h", "http://a/b/c/h"),
    ("g;x=1/./y", "http://a/b/c/g;x=1/y"),
    ("g;x=1/../y", "http://a/b/c/y"),
    ("g?y/./x", "http://a/b/c/g?y/./x"),
    ("g?y/../x", "http://a/b/c/g?y/../x"),
    ("g#s/./x", "http://a/b/c/g#s/./x"),
    ("g#s/../x", "http://a/b/c/g#s/../x"),
    ("http:g", "http:g"),
  ];
  assert_eq!(pairs.len(), 42);
  for (reference, resolved) in pairs {
    assert!(UriRef::parse(reference).is_ok(), "ref {reference:?}");
    assert!(Uri::parse(resolved).is_ok(), "resolved {resolved:?}");
  }
  assert!(Uri::parse("http://a/b/c/g").is_ok());
}

#[test]
fn validate_vectors_match_section_6_2_and_f2_item_5() {
  assert!(validate::origin_form("/chat?x=1").is_ok());
  assert!(validate::origin_form("/?").is_ok());
  assert!(validate::origin_form("//x").is_ok());
  assert!(validate::origin_form("/a:b@c;d=e").is_ok());

  for (input, kind, at) in [
    ("/sp ace", UriErrorKind::Path, 3),
    ("", UriErrorKind::Path, 0),
    ("/a#b", UriErrorKind::Path, 2),
    ("/a?b#c", UriErrorKind::Query, 4),
  ] {
    let err = validate::origin_form(input).unwrap_err();
    assert_eq!((err.kind(), err.at()), (kind, at), "{input:?}");
  }

  assert!(validate::query("a?b/c").is_ok());
  assert!(validate::query("").is_ok());
  let q_err = validate::query("a#").unwrap_err();
  assert_eq!((q_err.kind(), q_err.at()), (UriErrorKind::Query, 1));

  for ok_hp in ["example.com:443", "[::1]:8080", "[v1.a]", "h:"] {
    assert!(validate::host_port(ok_hp).is_ok(), "{ok_hp:?}");
  }

  for (input, kind, at) in [
    ("bad host", UriErrorKind::Host, 3),
    ("", UriErrorKind::Host, 0),
    (":80", UriErrorKind::Host, 0),
    ("user@host", UriErrorKind::Host, 4),
    ("h/x", UriErrorKind::Host, 1),
    ("ex%4z.com", UriErrorKind::Percent, 2),
    ("ex%4:443", UriErrorKind::Percent, 2),
    ("a:b@c", UriErrorKind::Port, 3),
    ("[::1]:8a", UriErrorKind::Port, 7),
    ("[v1.%41]", UriErrorKind::IpLiteral, 0),
    ("[::1]:%38%30", UriErrorKind::Port, 6),
    ("h:%38%30", UriErrorKind::Port, 2),
    ("b d@h", UriErrorKind::Host, 1),
  ] {
    let err = validate::host_port(input).unwrap_err();
    assert_eq!((err.kind(), err.at()), (kind, at), "{input:?}");
  }
}

#[test]
fn pct_encoding_vectors_match_section_6_5() {
  use pct::{EncodeSet, encode, encode_into, encoded_len};

  let cases: &[(&[u8], EncodeSet, &str)] = &[
    (
      b"bot:ord 1/BTC+ETH~_-.",
      EncodeSet::UNRESERVED,
      "bot%3Aord%201%2FBTC%2BETH~_-.",
    ),
    (b"", EncodeSet::UNRESERVED, ""),
    (&[0x00, 0xFF], EncodeSet::UNRESERVED, "%00%FF"),
    (b"a/b c", EncodeSet::PATH, "a/b%20c"),
    (b"a/b c", EncodeSet::PCHAR, "a%2Fb%20c"),
    (b"a&b=c+d", EncodeSet::QUERY, "a&b=c+d"),
    (b"a&b=c+d", EncodeSet::UNRESERVED, "a%26b%3Dc%2Bd"),
    (b"user:pw@x", EncodeSet::USERINFO, "user:pw%40x"),
    ("é".as_bytes(), EncodeSet::UNRESERVED, "%C3%A9"),
    (
      b"a&b=c+d/e?",
      EncodeSet::QUERY.remove(b'&').remove(b'=').remove(b'+'),
      "a%26b%3Dc%2Bd/e?",
    ),
  ];

  for &(input, set, want) in cases {
    assert_eq!(encoded_len(input, set), Some(want.len()), "{input:?}");
    assert_eq!(encode(input, set).to_string(), want, "{input:?}");
    let mut buf = vec![0xAAu8; want.len()];
    assert_eq!(encode_into(input, set, &mut buf), Ok(want.len()));
    assert_eq!(buf.as_slice(), want.as_bytes());
  }

  for set in [
    EncodeSet::UNRESERVED,
    EncodeSet::PCHAR,
    EncodeSet::PATH,
    EncodeSet::USERINFO,
    EncodeSet::QUERY,
  ] {
    assert_eq!(encode(b"%", set).to_string(), "%25");
  }

  let mut short = [0u8; 4];
  assert_eq!(
    encode_into(b"a b", EncodeSet::UNRESERVED, &mut short),
    Err(BufferTooSmall { need: 5, have: 4 })
  );
  assert_eq!(short, [0u8; 4]);
}

#[test]
fn pct_decoding_vectors_match_section_6_5() {
  use pct::{DecodeErrorKind, DecodeIntoError, decode, decode_into, decoded_len};

  for (input, want) in [(b"%2f%2F".as_slice(), b"//".as_slice()), (b"a+b", b"a+b")] {
    let streamed: Vec<u8> = decode(input).map(|r| r.unwrap()).collect();
    assert_eq!(streamed.as_slice(), want);
    assert_eq!(decoded_len(input), Ok(want.len()));
    let mut buf = vec![0u8; want.len()];
    assert_eq!(decode_into(input, &mut buf), Ok(want.len()));
    assert_eq!(buf.as_slice(), want);
  }

  let bad_cases = [
    (b"%".as_slice(), DecodeErrorKind::Truncated, 0usize),
    (b"%4", DecodeErrorKind::Truncated, 0),
    (b"ok%4", DecodeErrorKind::Truncated, 2),
    (b"%ZZ", DecodeErrorKind::NotHex, 0),
    (b"%4z", DecodeErrorKind::NotHex, 0),
    (b"%z", DecodeErrorKind::NotHex, 0),
    (b"%%41", DecodeErrorKind::NotHex, 0),
  ];

  for (input, want_kind, want_at) in bad_cases {
    let err = decoded_len(input).unwrap_err();
    assert_eq!((err.kind(), err.at()), (want_kind, want_at), "{input:?}");

    let iter_err = decode(input).find_map(Result::err).unwrap();
    assert_eq!(iter_err, err);

    let mut buf = [0xAAu8; 8];
    assert_eq!(
      decode_into(input, &mut buf),
      Err(DecodeIntoError::Invalid(err))
    );
    assert_eq!(buf, [0xAAu8; 8]);
  }

  let mut tiny = [0u8; 1];
  assert_eq!(
    decode_into(b"%41%42", &mut tiny),
    Err(DecodeIntoError::BufferTooSmall(BufferTooSmall {
      need: 2,
      have: 1,
    }))
  );
  assert_eq!(tiny, [0u8; 1]);
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn pct_heap_vectors_match_section_6_5() {
  use std::borrow::Cow;

  use pct::{DecodeUtf8Error, EncodeSet, decode_to_vec, decode_utf8, encode_to_cow};

  let borrowed = encode_to_cow(b"abc", EncodeSet::UNRESERVED);
  assert!(matches!(borrowed, Cow::Borrowed("abc")));
  assert_eq!(borrowed.as_ptr(), b"abc".as_ptr());

  let owned = encode_to_cow(b"a b", EncodeSet::UNRESERVED);
  assert!(matches!(owned, Cow::Owned(ref s) if s == "a%20b"));

  assert_eq!(decode_to_vec(b"%2f%2F").as_deref(), Ok(b"//".as_slice()));
  assert_eq!(decode_to_vec(b"a+b").as_deref(), Ok(b"a+b".as_slice()));

  let dec_owned = decode_utf8(b"%C3%A9").unwrap();
  assert!(matches!(dec_owned, Cow::Owned(ref s) if s == "é"));

  let dec_borrowed = decode_utf8(b"abc").unwrap();
  assert!(matches!(dec_borrowed, Cow::Borrowed("abc")));
  assert_eq!(dec_borrowed.as_ptr(), b"abc".as_ptr());

  let bad_pct_utf8 = decode_utf8(b"%FF").unwrap_err();
  assert!(matches!(
    bad_pct_utf8,
    DecodeUtf8Error::NotUtf8(err) if err.valid_up_to() == 0
  ));

  let bad_raw_utf8 = decode_utf8(&[0xFF]).unwrap_err();
  assert!(matches!(
    bad_raw_utf8,
    DecodeUtf8Error::NotUtf8(err) if err.valid_up_to() == 0
  ));
}
