//! Conformance vectors for §6.1–§6.5 and F2 item 5 using public API only.

use uri_proto::{
  Authority, BaseEndpoint, BufferTooSmall, DefaultPort, Endpoint, EndpointErrorKind, Host,
  JoinErrorKind, NormalizeError, NormalizeMode, PortTooLarge, ResolveError, Scheme, Uri,
  UriErrorKind, UriRef, pct, validate,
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
    ("http://[::1]:%zz/", UriErrorKind::Port, 13),
    ("http://u@h:%38%30/", UriErrorKind::Port, 11),
    ("http://u@h:%zz/", UriErrorKind::Port, 11),
    ("http://h:%38%30/", UriErrorKind::Port, 9),
    ("http://h:%zz/", UriErrorKind::Port, 9),
    ("http://h:%4/", UriErrorKind::Port, 9),
    ("http://h:%38%zz/", UriErrorKind::Port, 9),
    ("http://u:%zz@h/", UriErrorKind::Percent, 9),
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
    ("http://h:8a /", UriErrorKind::Port, 10),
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
  for (input, kind, at) in [
    ("u@h:%zz", UriErrorKind::Port, 4),
    ("h:%zz", UriErrorKind::Port, 2),
    ("[::1]:%zz", UriErrorKind::Port, 6),
    ("u@h:%41", UriErrorKind::Port, 4),
  ] {
    let err = Authority::parse(input).unwrap_err();
    assert_eq!((err.kind(), err.at()), (kind, at), "{input:?}");
  }
  for (input, kind, at) in [
    ("//h:%zz/", UriErrorKind::Port, 4),
    ("//u@h:%zz/", UriErrorKind::Port, 6),
    ("//[::1]:%zz/", UriErrorKind::Port, 8),
  ] {
    let err = UriRef::parse(input).unwrap_err();
    assert_eq!((err.kind(), err.at()), (kind, at), "{input:?}");
  }
  let u_pct = Uri::parse("http://u:%41@h/").unwrap();
  assert_eq!(u_pct.authority().unwrap().userinfo(), Some("u:%41"));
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
    ("a:b@c", UriErrorKind::Port, 2),
    ("a:80@c", UriErrorKind::Port, 4),
    ("[::1]:8a", UriErrorKind::Port, 7),
    ("[v1.%41]", UriErrorKind::IpLiteral, 0),
    ("[::1]:%38%30", UriErrorKind::Port, 6),
    ("h:%38%30", UriErrorKind::Port, 2),
    ("h:%zz", UriErrorKind::Port, 2),
    ("h:%4", UriErrorKind::Port, 2),
    ("h:%", UriErrorKind::Port, 2),
    ("h:%38%zz", UriErrorKind::Port, 2),
    ("h:%41@host", UriErrorKind::Port, 2),
    (":8a", UriErrorKind::Host, 0),
    (":%zz", UriErrorKind::Host, 0),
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

  let enc_plain = b"abc";
  let borrowed = encode_to_cow(enc_plain, EncodeSet::UNRESERVED);
  assert!(matches!(borrowed, Cow::Borrowed("abc")));
  assert_eq!(borrowed.as_ptr(), enc_plain.as_ptr());

  let owned = encode_to_cow(b"a b", EncodeSet::UNRESERVED);
  assert!(matches!(owned, Cow::Owned(ref s) if s == "a%20b"));

  assert_eq!(decode_to_vec(b"%2f%2F").as_deref(), Ok(b"//".as_slice()));
  assert_eq!(decode_to_vec(b"a+b").as_deref(), Ok(b"a+b".as_slice()));

  let dec_owned = decode_utf8(b"%C3%A9").unwrap();
  assert!(matches!(dec_owned, Cow::Owned(ref s) if s == "é"));

  let dec_plain = b"abc";
  let dec_borrowed = decode_utf8(dec_plain).unwrap();
  assert!(matches!(dec_borrowed, Cow::Borrowed("abc")));
  assert_eq!(dec_borrowed.as_ptr(), dec_plain.as_ptr());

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

#[test]
fn endpoint_consumer_and_rejection_vectors_match_section_6_3() {
  let hl = Endpoint::parse("wss://api.hyperliquid.xyz/ws").unwrap();
  assert_eq!(hl.scheme(), Scheme::Wss);
  assert!(hl.is_tls());
  assert_eq!(hl.port(), 443);
  assert_eq!(hl.host_for_dial(), "api.hyperliquid.xyz");
  assert_eq!(hl.path_and_query(), "/ws");
  let hl_rt = hl.request_target();
  assert_eq!(hl_rt.as_str(), Some("/ws"));
  assert_eq!(hl_rt.to_string(), "/ws");

  let v6 = Endpoint::parse("http://[::1]:8080/v1/orders").unwrap();
  assert_eq!(v6.scheme(), Scheme::Http);
  assert!(!v6.is_tls());
  assert_eq!(v6.port(), 8080);
  assert_eq!(v6.host_for_dial(), "::1");
  assert_eq!(v6.host_header(DefaultPort::Keep), "[::1]:8080");
  assert_eq!(v6.path_and_query(), "/v1/orders");
  assert_eq!(v6.request_target().as_str(), Some("/v1/orders"));

  let helius = Endpoint::parse("https://mainnet.helius-rpc.com?api-key=SECRET_MARKER").unwrap();
  assert_eq!(helius.scheme(), Scheme::Https);
  assert!(helius.is_tls());
  assert_eq!(helius.port(), 443);
  assert_eq!(helius.path_and_query(), "?api-key=SECRET_MARKER");
  let helius_rt = helius.request_target();
  assert_eq!(helius_rt.as_str(), None);
  assert_eq!(helius_rt.to_string(), "/?api-key=SECRET_MARKER");
  assert!(!format!("{helius:?}").contains("SECRET_MARKER"));
  assert!(!format!("{helius:#?}").contains("SECRET_MARKER"));

  let omni = Endpoint::parse(
    "https://omni.variational.io/v1/orders?client_order_id=bot%3Aord-1&instrument=BTC%2FUSDC",
  )
  .unwrap();
  assert_eq!(
    omni.path_and_query(),
    "/v1/orders?client_order_id=bot%3Aord-1&instrument=BTC%2FUSDC"
  );
  assert_eq!(
    omni.request_target().as_str(),
    Some("/v1/orders?client_order_id=bot%3Aord-1&instrument=BTC%2FUSDC")
  );

  for (input, kind, at) in [
    ("https://:443/p", EndpointErrorKind::EmptyHost, 8),
    ("https://user:pass@host/p", EndpointErrorKind::Userinfo, 8),
    ("https://host/p#frag", EndpointErrorKind::Fragment, 14),
    (
      "https://host/a b",
      EndpointErrorKind::Syntax(UriErrorKind::Path),
      14,
    ),
    (
      "https://host/%2",
      EndpointErrorKind::Syntax(UriErrorKind::Percent),
      13,
    ),
    (
      "https://host/%ZZ",
      EndpointErrorKind::Syntax(UriErrorKind::Percent),
      13,
    ),
    (
      "https://[::1/p",
      EndpointErrorKind::Syntax(UriErrorKind::IpLiteral),
      8,
    ),
    ("https://host:0/p", EndpointErrorKind::PortOutOfRange, 13),
    (
      "https://host:65536/p",
      EndpointErrorKind::PortOutOfRange,
      13,
    ),
    (
      "https://host/a\r\nb",
      EndpointErrorKind::Syntax(UriErrorKind::Path),
      14,
    ),
  ] {
    let err = Endpoint::parse(input).unwrap_err();
    assert_eq!((err.kind(), err.at()), (kind, at), "{input:?}: {err:?}");
  }
}

#[test]
fn endpoint_ports_host_header_target_and_rfc623_vectors_match_section_6_3() {
  struct EndpointRow<'a> {
    input: &'a str,
    port: u16,
    keep_host: &'a str,
    omit_host: &'a str,
    path_and_query: &'a str,
    target_str: Option<&'a str>,
    target_disp: &'a str,
  }

  let rows: &[EndpointRow<'_>] = &[
    EndpointRow {
      input: "http://example.com",
      port: 80,
      keep_host: "example.com",
      omit_host: "example.com",
      path_and_query: "",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "http://example.com/",
      port: 80,
      keep_host: "example.com",
      omit_host: "example.com",
      path_and_query: "/",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "http://example.com:/",
      port: 80,
      keep_host: "example.com",
      omit_host: "example.com",
      path_and_query: "/",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "http://example.com:80/",
      port: 80,
      keep_host: "example.com:80",
      omit_host: "example.com",
      path_and_query: "/",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "http://example.com:",
      port: 80,
      keep_host: "example.com",
      omit_host: "example.com",
      path_and_query: "",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "https://h:443/",
      port: 443,
      keep_host: "h:443",
      omit_host: "h",
      path_and_query: "/",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "https://h:0443/",
      port: 443,
      keep_host: "h:0443",
      omit_host: "h",
      path_and_query: "/",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "https://h:8443",
      port: 8443,
      keep_host: "h:8443",
      omit_host: "h:8443",
      path_and_query: "",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "http://[::1]",
      port: 80,
      keep_host: "[::1]",
      omit_host: "[::1]",
      path_and_query: "",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "ws://[::1]:9001/p",
      port: 9001,
      keep_host: "[::1]:9001",
      omit_host: "[::1]:9001",
      path_and_query: "/p",
      target_str: Some("/p"),
      target_disp: "/p",
    },
    EndpointRow {
      input: "ws://h:/",
      port: 80,
      keep_host: "h",
      omit_host: "h",
      path_and_query: "/",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "ws://h?q=1",
      port: 80,
      keep_host: "h",
      omit_host: "h",
      path_and_query: "?q=1",
      target_str: None,
      target_disp: "/?q=1",
    },
    EndpointRow {
      input: "ws://h/p?",
      port: 80,
      keep_host: "h",
      omit_host: "h",
      path_and_query: "/p?",
      target_str: Some("/p"),
      target_disp: "/p",
    },
    EndpointRow {
      input: "ws://h?",
      port: 80,
      keep_host: "h",
      omit_host: "h",
      path_and_query: "?",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "http://h/p?",
      port: 80,
      keep_host: "h",
      omit_host: "h",
      path_and_query: "/p?",
      target_str: Some("/p?"),
      target_disp: "/p?",
    },
    EndpointRow {
      input: "http://h?",
      port: 80,
      keep_host: "h",
      omit_host: "h",
      path_and_query: "?",
      target_str: None,
      target_disp: "/?",
    },
    EndpointRow {
      input: "ws://h:65535/",
      port: 65535,
      keep_host: "h:65535",
      omit_host: "h:65535",
      path_and_query: "/",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "ws://h:0065535/",
      port: 65535,
      keep_host: "h:0065535",
      omit_host: "h:0065535",
      path_and_query: "/",
      target_str: Some("/"),
      target_disp: "/",
    },
    EndpointRow {
      input: "WSS://Example.COM/Chat",
      port: 443,
      keep_host: "Example.COM",
      omit_host: "Example.COM",
      path_and_query: "/Chat",
      target_str: Some("/Chat"),
      target_disp: "/Chat",
    },
    EndpointRow {
      input: "http://example.com:80/~smith/home.html",
      port: 80,
      keep_host: "example.com:80",
      omit_host: "example.com",
      path_and_query: "/~smith/home.html",
      target_str: Some("/~smith/home.html"),
      target_disp: "/~smith/home.html",
    },
    EndpointRow {
      input: "http://EXAMPLE.com/%7Esmith/home.html",
      port: 80,
      keep_host: "EXAMPLE.com",
      omit_host: "EXAMPLE.com",
      path_and_query: "/%7Esmith/home.html",
      target_str: Some("/%7Esmith/home.html"),
      target_disp: "/%7Esmith/home.html",
    },
    EndpointRow {
      input: "http://EXAMPLE.com:/%7esmith/home.html",
      port: 80,
      keep_host: "EXAMPLE.com",
      omit_host: "EXAMPLE.com",
      path_and_query: "/%7esmith/home.html",
      target_str: Some("/%7esmith/home.html"),
      target_disp: "/%7esmith/home.html",
    },
    EndpointRow {
      input: "https://01.2.3.4/",
      port: 443,
      keep_host: "01.2.3.4",
      omit_host: "01.2.3.4",
      path_and_query: "/",
      target_str: Some("/"),
      target_disp: "/",
    },
  ];

  for row in rows {
    let ep = Endpoint::parse(row.input).unwrap_or_else(|e| panic!("{:?}: {e}", row.input));
    assert_eq!(ep.as_str(), row.input);
    assert_eq!(ep.to_string(), row.input);
    assert_eq!(ep.port(), row.port, "{:?}", row.input);
    assert_eq!(
      ep.host_header(DefaultPort::Keep),
      row.keep_host,
      "{:?}",
      row.input
    );
    assert_eq!(
      ep.host_header(DefaultPort::Omit),
      row.omit_host,
      "{:?}",
      row.input
    );
    assert_eq!(ep.path_and_query(), row.path_and_query, "{:?}", row.input);

    let rt = ep.request_target();
    assert_eq!(rt.as_str(), row.target_str, "{:?}", row.input);
    assert_eq!(rt.to_string(), row.target_disp, "{:?}", row.input);
    assert_eq!(rt.rendered_len(), row.target_disp.len(), "{:?}", row.input);
    let mut buf = vec![0xAAu8; row.target_disp.len()];
    assert_eq!(rt.write_into(&mut buf), Ok(row.target_disp.len()));
    assert_eq!(buf.as_slice(), row.target_disp.as_bytes());
  }

  let wss_mixed = Endpoint::parse("WSS://Example.COM/Chat").unwrap();
  assert_eq!(wss_mixed.scheme(), Scheme::Wss);
  assert_eq!(wss_mixed.host_for_dial(), "Example.COM");

  let rare_num = Endpoint::parse("https://01.2.3.4/").unwrap();
  check_host(
    rare_num.host(),
    ExpectedHost::RegName("01.2.3.4"),
    "https://01.2.3.4/",
  );

  // RFC 3986 §6.2.3 four example.com forms agree on port(), target, and host_header(Omit).
  let rfc623_forms = [
    "http://example.com",
    "http://example.com/",
    "http://example.com:/",
    "http://example.com:80/",
  ];
  for form in rfc623_forms {
    let ep = Endpoint::parse(form).unwrap();
    assert_eq!(ep.port(), 80, "{form}");
    assert_eq!(ep.host_header(DefaultPort::Omit), "example.com", "{form}");
    assert_eq!(ep.request_target().as_str(), Some("/"), "{form}");
    let want_keep = if form == "http://example.com:80/" {
      "example.com:80"
    } else {
      "example.com"
    };
    assert_eq!(ep.host_header(DefaultPort::Keep), want_keep, "{form}");
  }

  // RFC 9110 §4.2.3 three smith spellings preserved verbatim.
  for (smith, want_hk, want_pq) in [
    (
      "http://example.com:80/~smith/home.html",
      "example.com:80",
      "/~smith/home.html",
    ),
    (
      "http://EXAMPLE.com/%7Esmith/home.html",
      "EXAMPLE.com",
      "/%7Esmith/home.html",
    ),
    (
      "http://EXAMPLE.com:/%7esmith/home.html",
      "EXAMPLE.com",
      "/%7esmith/home.html",
    ),
  ] {
    let ep = Endpoint::parse(smith).unwrap();
    assert_eq!(ep.host_header(DefaultPort::Keep), want_hk);
    assert_eq!(ep.path_and_query(), want_pq);
    assert_eq!(ep.request_target().as_str(), Some(want_pq));
  }
}

#[test]
fn endpoint_moved_wsurl_and_error_vectors_match_section_6_3() {
  let moved_ok = [
    (
      "ws://example.com/chat?x=1",
      Scheme::Ws,
      80u16,
      "example.com",
      "example.com",
      "example.com",
      "/chat?x=1",
    ),
    (
      "wss://example.com:8443",
      Scheme::Wss,
      8443,
      "example.com:8443",
      "example.com:8443",
      "example.com",
      "/",
    ),
    (
      "ws://[::1]/p",
      Scheme::Ws,
      80,
      "[::1]",
      "[::1]",
      "::1",
      "/p",
    ),
    (
      "WS://example.com/chat",
      Scheme::Ws,
      80,
      "example.com",
      "example.com",
      "example.com",
      "/chat",
    ),
    (
      "Wss://example.com/",
      Scheme::Wss,
      443,
      "example.com",
      "example.com",
      "example.com",
      "/",
    ),
    (
      "ws://example.com:80/p",
      Scheme::Ws,
      80,
      "example.com:80",
      "example.com",
      "example.com",
      "/p",
    ),
    (
      "wss://example.com:443/p",
      Scheme::Wss,
      443,
      "example.com:443",
      "example.com",
      "example.com",
      "/p",
    ),
  ];
  for (input, scheme, port, hk, ho, dial, target) in moved_ok {
    let ep = Endpoint::parse(input).unwrap_or_else(|e| panic!("{input:?}: {e}"));
    assert_eq!(ep.scheme(), scheme, "{input:?}");
    assert_eq!(ep.port(), port, "{input:?}");
    assert_eq!(ep.host_header(DefaultPort::Keep), hk, "{input:?}");
    assert_eq!(ep.host_header(DefaultPort::Omit), ho, "{input:?}");
    assert_eq!(ep.host_for_dial(), dial, "{input:?}");
    assert_eq!(ep.request_target().to_string(), target, "{input:?}");
  }

  // http://h/ is accepted by Endpoint; drivers check scheme separately.
  assert_eq!(Endpoint::parse("http://h/").unwrap().scheme(), Scheme::Http);

  let errors = [
    // Moved from WsUrl rejects_bad_urls:
    ("ws://", EndpointErrorKind::EmptyHost, 5),
    ("ws://h/p#frag", EndpointErrorKind::Fragment, 8),
    ("ws://h#frag", EndpointErrorKind::Fragment, 6),
    ("wss://user@h/", EndpointErrorKind::Userinfo, 6),
    (
      "ws://[::1/p",
      EndpointErrorKind::Syntax(UriErrorKind::IpLiteral),
      5,
    ),
    (
      "ws://[::1]x/p",
      EndpointErrorKind::Syntax(UriErrorKind::Host),
      10,
    ),
    ("ws://h:70000/", EndpointErrorKind::PortOutOfRange, 7),
    ("ws://h:0/", EndpointErrorKind::PortOutOfRange, 7),
    // Endpoint errors table:
    ("https://ex%41mple.com/", EndpointErrorKind::EncodedHost, 10),
    ("https://[v1.x]/", EndpointErrorKind::IpvFuture, 8),
    ("ftp://h/", EndpointErrorKind::UnsupportedScheme, 0),
    ("http:/p", EndpointErrorKind::MissingAuthority, 5),
    ("https:p", EndpointErrorKind::MissingAuthority, 6),
    ("https://h/p#", EndpointErrorKind::Fragment, 11),
    ("https:///p", EndpointErrorKind::EmptyHost, 8),
    (
      "example.com/x",
      EndpointErrorKind::Syntax(UriErrorKind::Scheme),
      11,
    ),
    (
      "ws://h:99999999999999999999/",
      EndpointErrorKind::PortOutOfRange,
      7,
    ),
    (
      "ws://h:+80/",
      EndpointErrorKind::Syntax(UriErrorKind::Port),
      7,
    ),
    (
      "ws://[fe80::1%25eth0]/",
      EndpointErrorKind::Syntax(UriErrorKind::IpLiteral),
      5,
    ),
    ("wss://@h/", EndpointErrorKind::Userinfo, 6),
    (
      "http://h:80:90/",
      EndpointErrorKind::Syntax(UriErrorKind::Port),
      11,
    ),
    (
      "https://bücher.de/",
      EndpointErrorKind::Syntax(UriErrorKind::Host),
      9,
    ),
  ];
  for (input, kind, at) in errors {
    let err = Endpoint::parse(input).unwrap_err();
    assert_eq!((err.kind(), err.at()), (kind, at), "{input:?}: {err:?}");
  }
}

#[test]
fn base_endpoint_and_join_vectors_match_section_6_4() {
  let ok_rows = [
    (
      "https://api.venue.com/v1",
      "/orders",
      "https://api.venue.com/v1/orders",
      "/v1/orders",
    ),
    (
      "https://api.venue.com/v1/",
      "/orders",
      "https://api.venue.com/v1/orders",
      "/v1/orders",
    ),
    (
      "https://api.venue.com/v1",
      "orders",
      "https://api.venue.com/v1/orders",
      "/v1/orders",
    ),
    (
      "https://api.venue.com/v1/",
      "orders",
      "https://api.venue.com/v1/orders",
      "/v1/orders",
    ),
    (
      "https://api.venue.com",
      "orders",
      "https://api.venue.com/orders",
      "/orders",
    ),
    (
      "https://api.venue.com",
      "/orders",
      "https://api.venue.com/orders",
      "/orders",
    ),
    ("https://api.venue.com", "", "https://api.venue.com/", "/"),
    (
      "https://api.venue.com",
      "?x=1",
      "https://api.venue.com/?x=1",
      "/?x=1",
    ),
    (
      "https://api.venue.com/v1",
      "",
      "https://api.venue.com/v1",
      "/v1",
    ),
    (
      "https://api.venue.com/v1",
      "?x=1",
      "https://api.venue.com/v1?x=1",
      "/v1?x=1",
    ),
    (
      "https://api.venue.com/v1",
      "orders?symbol=BTC%2DUSD",
      "https://api.venue.com/v1/orders?symbol=BTC%2DUSD",
      "/v1/orders?symbol=BTC%2DUSD",
    ),
    (
      "https://api.venue.com/v1",
      "orders:cancel",
      "https://api.venue.com/v1/orders:cancel",
      "/v1/orders:cancel",
    ),
    (
      "https://api.venue.com/v1/",
      "/",
      "https://api.venue.com/v1/",
      "/v1/",
    ),
    ("https://h/v1/", "?x", "https://h/v1/?x", "/v1/?x"),
    (
      "https://api.venue.com/v1",
      "a?x=../y",
      "https://api.venue.com/v1/a?x=../y",
      "/v1/a?x=../y",
    ),
    (
      "https://api.venue.com/v1",
      "BTC%2FUSDC",
      "https://api.venue.com/v1/BTC%2FUSDC",
      "/v1/BTC%2FUSDC",
    ),
    ("wss://h/v1", "chat?", "wss://h/v1/chat?", "/v1/chat"),
    ("wss://h", "?", "wss://h/?", "/"),
    (
      "https://api.venue.com/v1",
      ".x",
      "https://api.venue.com/v1/.x",
      "/v1/.x",
    ),
    (
      "https://api.venue.com/v1",
      "..x",
      "https://api.venue.com/v1/..x",
      "/v1/..x",
    ),
    (
      "https://api.venue.com/v1",
      ".well-known",
      "https://api.venue.com/v1/.well-known",
      "/v1/.well-known",
    ),
  ];

  for (base_str, path, want_abs, want_target) in ok_rows {
    let base = BaseEndpoint::parse(base_str).unwrap_or_else(|e| panic!("{base_str:?}: {e}"));
    let joined = base
      .join(path)
      .unwrap_or_else(|e| panic!("{base_str:?} + {path:?}: {e}"));
    assert_eq!(joined.to_string(), want_abs, "{base_str:?} + {path:?}");
    assert_eq!(joined.rendered_len(), want_abs.len());

    let mut uri_buf = vec![0xAAu8; want_abs.len()];
    assert_eq!(joined.write_into(&mut uri_buf), Ok(want_abs.len()));
    assert_eq!(uri_buf.as_slice(), want_abs.as_bytes());

    let rt = joined.target();
    assert_eq!(rt.to_string(), want_target, "{base_str:?} + {path:?}");
    assert_eq!(rt.rendered_len(), want_target.len());
    let mut rt_buf = vec![0xBBu8; want_target.len()];
    assert_eq!(rt.write_into(&mut rt_buf), Ok(want_target.len()));
    assert_eq!(rt_buf.as_slice(), want_target.as_bytes());
  }

  let join_errors = [
    ("//evil.com/x", JoinErrorKind::NetworkPath, 0usize),
    ("../admin", JoinErrorKind::DotSegment, 0),
    ("a/./b", JoinErrorKind::DotSegment, 2),
    ("a/%2E%2E/b", JoinErrorKind::DotSegment, 2),
    ("/v2/..", JoinErrorKind::DotSegment, 4),
    ("../a b", JoinErrorKind::DotSegment, 0),
    ("orders#x", JoinErrorKind::Fragment, 6),
    ("orders x", JoinErrorKind::Syntax(UriErrorKind::Path), 6),
    ("a%2", JoinErrorKind::Syntax(UriErrorKind::Percent), 1),
    ("orders?x#y", JoinErrorKind::Fragment, 8),
    ("x/..%2F..%2Fadmin", JoinErrorKind::DotSegment, 2),
    ("..;/admin", JoinErrorKind::DotSegment, 0),
    ("..%5Cadmin", JoinErrorKind::DotSegment, 0),
    ("%2e%2e%2fadmin", JoinErrorKind::DotSegment, 0),
    ("a?%zz", JoinErrorKind::Syntax(UriErrorKind::Percent), 2),
    ("a%2F..", JoinErrorKind::DotSegment, 0),
    (".;x", JoinErrorKind::DotSegment, 0),
    ("..;x", JoinErrorKind::DotSegment, 0),
    ("%2E", JoinErrorKind::DotSegment, 0),
    (".%2E", JoinErrorKind::DotSegment, 0),
    ("%2E%2E;x", JoinErrorKind::DotSegment, 0),
    ("a/.;/b", JoinErrorKind::DotSegment, 2),
  ];
  let base = BaseEndpoint::parse("https://api.venue.com/v1").unwrap();
  for (path, kind, at) in join_errors {
    let err = base.join(path).unwrap_err();
    assert_eq!((err.kind(), err.at()), (kind, at), "{path:?}: {err:?}");
  }

  let base_q = BaseEndpoint::parse("https://h/v1?k=1").unwrap_err();
  assert_eq!((base_q.kind(), base_q.at()), (EndpointErrorKind::Query, 12));
  let base_f = BaseEndpoint::parse("https://h/v1#f").unwrap_err();
  assert_eq!(
    (base_f.kind(), base_f.at()),
    (EndpointErrorKind::Fragment, 12)
  );
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn endpoint_and_join_request_target_to_cow() {
  use std::borrow::Cow;

  let helius = Endpoint::parse("https://mainnet.helius-rpc.com?api-key=SECRET_MARKER").unwrap();
  let helius_cow = helius.request_target().to_cow();
  assert!(matches!(helius_cow, Cow::Owned(ref s) if s == "/?api-key=SECRET_MARKER"));

  let base = BaseEndpoint::parse("https://api.venue.com/v1").unwrap();
  let joined = base.join("").unwrap();
  let joined_cow = joined.target().to_cow();
  assert!(matches!(joined_cow, Cow::Borrowed("/v1")));

  let root_base = BaseEndpoint::parse("https://api.venue.com").unwrap();
  let root_joined = root_base.join("/orders").unwrap();
  let root_cow = root_joined.target().to_cow();
  assert!(matches!(root_cow, Cow::Borrowed("/orders")));
}

fn check_resolved_uri_invariants(resolved: Uri<'_>) {
  let reparsed = Uri::parse(resolved.as_str())
    .unwrap_or_else(|e| panic!("resolved URI {:?} failed re-parse: {e}", resolved.as_str()));
  assert_eq!(resolved.scheme(), reparsed.scheme());
  match (resolved.authority(), reparsed.authority()) {
    (Some(got), Some(want)) => {
      assert_eq!(got.as_str(), want.as_str());
      assert_eq!(got.userinfo(), want.userinfo());
      assert_eq!(got.host_str(), want.host_str());
      match (got.host(), want.host()) {
        (Host::RegName(a), Host::RegName(b))
        | (Host::Ipv4(a), Host::Ipv4(b))
        | (Host::Ipv6(a), Host::Ipv6(b))
        | (Host::IpvFuture(a), Host::IpvFuture(b)) => assert_eq!(a, b),
        (a, b) => panic!(
          "host variant mismatch on {:?}: {a:?} vs {b:?}",
          resolved.as_str()
        ),
      }
      assert_eq!(got.port_str(), want.port_str());
      assert_eq!(got.port(), want.port());
    }
    (None, None) => {}
    (a, b) => panic!(
      "authority presence mismatch on {:?}: {a:?} vs {b:?}",
      resolved.as_str()
    ),
  }
  assert_eq!(resolved.path(), reparsed.path());
  assert_eq!(resolved.query(), reparsed.query());
  assert_eq!(resolved.fragment(), reparsed.fragment());
}

fn check_resolve_case(base_str: &str, ref_str: &str, want: Result<&str, ResolveError>) {
  let base = Uri::parse(base_str).unwrap_or_else(|e| panic!("base {base_str:?}: {e}"));
  let ref_ = UriRef::parse(ref_str).unwrap_or_else(|e| panic!("ref {ref_str:?}: {e}"));
  let max_len = base.resolved_max_len(ref_);

  for fill in [0x00u8, b'/'] {
    let mut out = vec![fill; max_len];
    let got = base.resolve_into(ref_, &mut out);
    match (got, want) {
      (Ok(u), Ok(want_str)) => {
        assert_eq!(
          u.as_str(),
          want_str,
          "{base_str:?} + {ref_str:?} (fill={fill:#04x})"
        );
        assert!(u.as_str().len() <= max_len);
        check_resolved_uri_invariants(u);
      }
      (Err(e), Err(want_err)) => {
        assert_eq!(e, want_err, "{base_str:?} + {ref_str:?} (fill={fill:#04x})");
        assert!(
          out.iter().all(|&b| b == fill),
          "{base_str:?} + {ref_str:?}: buffer touched on error"
        );
      }
      (left, right) => panic!("{base_str:?} + {ref_str:?}: got {left:?}, want {right:?}"),
    }
  }

  match want {
    Ok(_) if max_len > 0 => {
      let mut short = vec![0x5Au8; max_len - 1];
      let err = base.resolve_into(ref_, &mut short).unwrap_err();
      assert_eq!(
        err,
        ResolveError::BufferTooSmall(BufferTooSmall {
          need: max_len,
          have: max_len - 1,
        }),
        "{base_str:?} + {ref_str:?}"
      );
      assert!(
        short.iter().all(|&b| b == 0x5A),
        "{base_str:?} + {ref_str:?}: short buffer touched on BufferTooSmall"
      );
    }
    Err(want_err) => {
      let empty_err = base.resolve_into(ref_, &mut []).unwrap_err();
      assert_eq!(
        empty_err, want_err,
        "{base_str:?} + {ref_str:?} with empty out"
      );
    }
    Ok(_) => {}
  }
}

const RFC3986_SECTION_5_4_VECTORS: [(&str, &str); 42] = [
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

const APPENDIX_C_RESOLUTION_ROWS: [(&str, &str, Result<&str, ResolveError>); 48] = [
  // R1..R48 verbatim from Revision 2 Appendix C
  (
    "http://a/b",
    "x:/.//y",
    Err(ResolveError::AuthoritylessDoubleSlash),
  ),
  ("s:a", "//h/.//x", Ok("s://h//x")),
  ("s:a", "/.//b", Err(ResolveError::AuthoritylessDoubleSlash)),
  ("file:///a/b", "/.//c", Ok("file:////c")),
  ("http://a/b", "x:a/./b/../c", Ok("x:a/c")),
  ("http://a/b", "x:../a", Ok("x:a")),
  ("http://a/b", "x:.", Ok("x:")),
  ("http://a/b", "//g/a/../b", Ok("http://g/b")),
  ("http://a/b", "//", Ok("http://")),
  ("http://a/b/../c", "", Ok("http://a/b/../c")),
  ("http://a/b/../c?q", "#f", Ok("http://a/b/../c?q#f")),
  ("http://a/b?q", "?", Ok("http://a/b?")),
  ("http://a/b?q", "#", Ok("http://a/b?q#")),
  ("http://a/b?q#f", "", Ok("http://a/b?q")),
  ("http://a/b?q#f", "?y", Ok("http://a/b?y")),
  ("http://a/b?x/y", "g", Ok("http://a/g")),
  ("http://a/b/c?x/y/z", "../g", Ok("http://a/g")),
  ("s:", "a", Ok("s:a")),
  ("s:", "./a", Ok("s:a")),
  ("s:", "..", Ok("s:")),
  ("s:a", "..", Ok("s:")),
  ("s:a/b", "../c", Ok("s:/c")),
  ("s:a/b", "..", Ok("s:/")),
  ("s:/a/b", "c", Ok("s:/a/c")),
  ("file:///a/b", "../../../c", Ok("file:///c")),
  ("http://a", "..", Ok("http://a/")),
  ("http://a", ".", Ok("http://a/")),
  ("http://a", "./g/..", Ok("http://a/")),
  ("http://a/b/c/d", "/a/b/../../../g", Ok("http://a/g")),
  (
    "http://a/b/c/d",
    "..a/.b/c../d./...",
    Ok("http://a/b/c/..a/.b/c../d./..."),
  ),
  ("http://a/b//c", "..", Ok("http://a/b/")),
  ("http://a/b/c//", "../../g", Ok("http://a/b/g")),
  ("http://a//b", "../../../g", Ok("http://a/g")),
  ("http://a/b/./c/../d", "g", Ok("http://a/b/g")),
  ("http://a/b", "g/..", Ok("http://a/")),
  ("http://a/b", "g/.", Ok("http://a/g/")),
  ("http://a/b", "/..", Ok("http://a/")),
  ("http://a/b", "/.", Ok("http://a/")),
  ("http://a/b", ".", Ok("http://a/")),
  ("HTTP://a/b", "http:g", Ok("http:g")),
  ("HTTP://A/b", "g", Ok("HTTP://A/g")),
  ("http://a/b/..", "g", Ok("http://a/b/g")),
  ("http://a/b/%2e%2e", "g", Ok("http://a/b/g")),
  ("http://a/b/.", "g", Ok("http://a/b/g")),
  ("http://a/b/c", "%2e/g", Ok("http://a/b/%2e/g")),
  ("http://a/b/%2e%2e/c", "../g", Ok("http://a/b/g")),
  ("http://u:p@h:80/a", "//g", Ok("http://g")),
  (
    "http://u:p@h:80/a/b",
    "../c?d#e",
    Ok("http://u:p@h:80/c?d#e"),
  ),
];

#[test]
fn resolve_rfc3986_section_5_4_and_appendix_c_rows() {
  for (reference, want) in RFC3986_SECTION_5_4_VECTORS {
    check_resolve_case("http://a/b/c/d;p?q", reference, Ok(want));
  }
  for (base, reference, want) in APPENDIX_C_RESOLUTION_ROWS {
    check_resolve_case(base, reference, want);
  }

  // F12 error precedence pin: guard wins over BufferTooSmall on empty buffer.
  let b = Uri::parse("s:").unwrap();
  let r = UriRef::parse(".///bar").unwrap();
  assert_eq!(
    b.resolve_into(r, &mut []).err(),
    Some(ResolveError::AuthoritylessDoubleSlash)
  );
}

#[test]
fn resolve_authority_offset_rebasing_and_accessors() {
  // R47: base userinfo and port do not survive a new authority.
  let b47 = Uri::parse("http://u:p@h:80/a").unwrap();
  let r47 = UriRef::parse("//g").unwrap();
  let mut buf47 = [0u8; 32];
  let u47 = b47.resolve_into(r47, &mut buf47).unwrap();
  assert_eq!(u47.as_str(), "http://g");
  let a47 = u47.authority().unwrap();
  assert_eq!(a47.as_str(), "g");
  assert_eq!(a47.userinfo(), None);
  assert!(matches!(a47.host(), Host::RegName("g")));
  assert_eq!(a47.host_str(), "g");
  assert_eq!(a47.port_str(), None);
  assert_eq!(a47.port(), Ok(None));

  // R48: base authority copied verbatim with userinfo and port.
  let b48 = Uri::parse("http://u:p@h:80/a/b").unwrap();
  let r48 = UriRef::parse("../c?d#e").unwrap();
  let mut buf48 = [0u8; 64];
  let u48 = b48.resolve_into(r48, &mut buf48).unwrap();
  assert_eq!(u48.as_str(), "http://u:p@h:80/c?d#e");
  let a48 = u48.authority().unwrap();
  assert_eq!(a48.userinfo(), Some("u:p"));
  assert!(matches!(a48.host(), Host::RegName("h")));
  assert_eq!(a48.host_str(), "h");
  assert_eq!(a48.port_str(), Some("80"));
  assert_eq!(a48.port(), Ok(Some(80)));
  assert_eq!(u48.path(), "/c");
  assert_eq!(u48.query(), Some("d"));
  assert_eq!(u48.fragment(), Some("e"));

  // F10: relative //authority with userinfo and port rebased onto a different scheme length.
  let b_rel = Uri::parse("https://u1:p1@h1:443/a/b").unwrap();
  let r_rel = UriRef::parse("//u2:p2@[::1]:8443/x/../y?q#f").unwrap();
  let mut buf_rel = [0u8; 64];
  let u_rel = b_rel.resolve_into(r_rel, &mut buf_rel).unwrap();
  assert_eq!(u_rel.as_str(), "https://u2:p2@[::1]:8443/y?q#f");
  check_resolved_uri_invariants(u_rel);
  let a_rel = u_rel.authority().unwrap();
  assert_eq!(a_rel.userinfo(), Some("u2:p2"));
  assert!(matches!(a_rel.host(), Host::Ipv6("::1")));
  assert_eq!(a_rel.host_str(), "[::1]");
  assert_eq!(a_rel.port_str(), Some("8443"));
  assert_eq!(a_rel.port(), Ok(Some(8443)));

  // F10: R.scheme with userinfo and IPv4 port against authorityless base.
  let b_sch = Uri::parse("s:a").unwrap();
  let r_sch = UriRef::parse("https://u3:p3@127.0.0.1:9000/./p").unwrap();
  let mut buf_sch = [0u8; 64];
  let u_sch = b_sch.resolve_into(r_sch, &mut buf_sch).unwrap();
  assert_eq!(u_sch.as_str(), "https://u3:p3@127.0.0.1:9000/p");
  check_resolved_uri_invariants(u_sch);
}

#[test]
fn resolve_error_display_source_and_redaction() {
  use core::error::Error as _;

  let base = Uri::parse("http://USERMARK@HOSTMARK:8080/PATHMARK").unwrap();
  let r_ok = UriRef::parse("SUBMARK?QUERYMARK#FRAGMARK").unwrap();
  let mut short = [0u8; 2];
  let err_small = base.resolve_into(r_ok, &mut short).unwrap_err();
  assert!(err_small.source().is_some());
  let dbg_small = format!("{err_small:?}");
  let disp_small = format!("{err_small}");
  assert!(!dbg_small.contains("MARK"));
  assert!(!disp_small.contains("MARK"));

  let authless = Uri::parse("s:").unwrap();
  let r_dbl = UriRef::parse(".///SECRETMARK").unwrap();
  let err_dbl = authless.resolve_into(r_dbl, &mut []).unwrap_err();
  assert!(err_dbl.source().is_none());
  assert!(!format!("{err_dbl:?}").contains("SECRETMARK"));
  assert!(!format!("{err_dbl}").contains("SECRETMARK"));
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn resolve_to_string_matches_rfc_and_appendix_c() {
  for (reference, want) in RFC3986_SECTION_5_4_VECTORS {
    let base = Uri::parse("http://a/b/c/d;p?q").unwrap();
    let ref_ = UriRef::parse(reference).unwrap();
    assert_eq!(base.resolve_to_string(ref_).as_deref(), Ok(want));
  }
  for (base_str, ref_str, want) in APPENDIX_C_RESOLUTION_ROWS {
    let base = Uri::parse(base_str).unwrap();
    let ref_ = UriRef::parse(ref_str).unwrap();
    assert_eq!(
      base.resolve_to_string(ref_).as_deref(),
      want.as_deref(),
      "{base_str:?} + {ref_str:?}"
    );
  }
}

fn check_normalize_case(
  mode: NormalizeMode,
  input: &str,
  want: Result<&str, NormalizeError>,
  want_host: Option<ExpectedHost<'_>>,
) {
  let uri = Uri::parse(input).unwrap_or_else(|e| panic!("input {input:?}: {e}"));
  let max_len = uri.normalized_max_len(mode);

  for fill in [0x00u8, b'/'] {
    let mut out = vec![fill; max_len];
    let got = uri.normalize_into(mode, &mut out);
    match (got, want) {
      (Ok(u), Ok(want_str)) => {
        assert_eq!(
          u.as_str(),
          want_str,
          "{mode:?} {input:?} (fill={fill:#04x})"
        );
        assert!(u.as_str().len() <= max_len);
        check_resolved_uri_invariants(u);
        if let Some(expected_host) = want_host {
          check_host(u.authority().unwrap().host(), expected_host, input);
        }
      }
      (Err(e), Err(want_err)) => {
        assert_eq!(e, want_err, "{mode:?} {input:?} (fill={fill:#04x})");
        assert!(
          out.iter().all(|&b| b == fill),
          "{mode:?} {input:?}: buffer touched on error"
        );
      }
      (left, right) => panic!("{mode:?} {input:?}: got {left:?}, want {right:?}"),
    }
  }

  match want {
    Ok(_) if max_len > 0 => {
      let mut short = vec![0x5Au8; max_len - 1];
      let err = uri.normalize_into(mode, &mut short).unwrap_err();
      assert_eq!(
        err,
        NormalizeError::BufferTooSmall(BufferTooSmall {
          need: max_len,
          have: max_len - 1,
        }),
        "{mode:?} {input:?}"
      );
      assert!(
        short.iter().all(|&b| b == 0x5A),
        "{mode:?} {input:?}: short buffer touched on BufferTooSmall"
      );
    }
    Err(want_err) => {
      let empty_err = uri.normalize_into(mode, &mut []).unwrap_err();
      assert_eq!(empty_err, want_err, "{mode:?} {input:?} with empty out");
    }
    Ok(_) => {}
  }
}

const APPENDIX_C_NORMALIZATION_ROWS: [(NormalizeMode, &str, Result<&str, NormalizeError>); 45] = [
  // N1..N45 verbatim from Revision 2 Appendix C
  (NormalizeMode::Scheme, "foo://h", Ok("foo://h/")),
  (NormalizeMode::Scheme, "foo://h:", Ok("foo://h/")),
  (NormalizeMode::Scheme, "foo://h:80", Ok("foo://h:80/")),
  (NormalizeMode::Scheme, "foo://H:443/", Ok("foo://h:443/")),
  (NormalizeMode::Syntax, "http://h:", Ok("http://h:")),
  (NormalizeMode::Syntax, "http://h", Ok("http://h")),
  (NormalizeMode::Syntax, "http://h:80/", Ok("http://h:80/")),
  (NormalizeMode::Scheme, "http://h?q", Ok("http://h/?q")),
  (NormalizeMode::Scheme, "HTTP://h:80", Ok("http://h/")),
  (NormalizeMode::Scheme, "http://h:0080/", Ok("http://h/")),
  (
    NormalizeMode::Scheme,
    "http://h:08080/",
    Ok("http://h:08080/"),
  ),
  (NormalizeMode::Scheme, "https://h:80/", Ok("https://h:80/")),
  (NormalizeMode::Scheme, "http://h:443/", Ok("http://h:443/")),
  (NormalizeMode::Scheme, "http://:80/", Ok("http:///")),
  (NormalizeMode::Scheme, "http://@h/", Ok("http://@h/")),
  (NormalizeMode::Scheme, "http:", Ok("http:")),
  (NormalizeMode::Scheme, "http:/", Ok("http:/")),
  (NormalizeMode::Scheme, "mailto:a", Ok("mailto:a")),
  (
    NormalizeMode::Scheme,
    "http://h:99999999999999999999/",
    Ok("http://h:99999999999999999999/"),
  ),
  (NormalizeMode::Syntax, "s:a/../b", Ok("s:/b")),
  (NormalizeMode::Syntax, "s:a/..", Ok("s:/")),
  (NormalizeMode::Syntax, "s:.", Ok("s:")),
  (NormalizeMode::Syntax, "s:./a:b", Ok("s:a:b")),
  (
    NormalizeMode::Syntax,
    "s:/.//a",
    Err(NormalizeError::AuthoritylessDoubleSlash),
  ),
  (
    NormalizeMode::Syntax,
    "s:/%2e//a",
    Err(NormalizeError::AuthoritylessDoubleSlash),
  ),
  (
    NormalizeMode::Syntax,
    "s:a/..//b",
    Err(NormalizeError::AuthoritylessDoubleSlash),
  ),
  (NormalizeMode::Syntax, "s:.//a", Ok("s:/a")),
  (
    NormalizeMode::Syntax,
    "s:.///a",
    Err(NormalizeError::AuthoritylessDoubleSlash),
  ),
  (NormalizeMode::Syntax, "s://h/.//a", Ok("s://h//a")),
  (
    NormalizeMode::Syntax,
    "http://[::FFFF:1.2.3.4]/",
    Ok("http://[::ffff:1.2.3.4]/"),
  ),
  (
    NormalizeMode::Syntax,
    "http://[V1.AbC]/",
    Ok("http://[v1.abc]/"),
  ),
  (
    NormalizeMode::Syntax,
    "http://U%73er:%7e%3a@H/",
    Ok("http://User:~%3A@h/"),
  ),
  (
    NormalizeMode::Syntax,
    "http://h/%7B%7b%3A%3a%21",
    Ok("http://h/%7B%7B%3A%3A%21"),
  ),
  (
    NormalizeMode::Syntax,
    "http://ex%41mple.COM/",
    Ok("http://example.com/"),
  ),
  (
    NormalizeMode::Syntax,
    "http://%c3%a9.EXAMPLE/",
    Ok("http://%C3%A9.example/"),
  ),
  (
    NormalizeMode::Syntax,
    "http://h/A?B%7e/../c%2f#D%7e/./e%3f",
    Ok("http://h/A?B~/../c%2F#D~/./e%3F"),
  ),
  (
    NormalizeMode::Syntax,
    "http://h/%2e%2e%2e",
    Ok("http://h/..."),
  ),
  (NormalizeMode::Syntax, "http://h/..%2e", Ok("http://h/...")),
  (NormalizeMode::Syntax, "http://h/.%2E/a", Ok("http://h/a")),
  (NormalizeMode::Syntax, "http://h/a/%2E", Ok("http://h/a/")),
  (
    NormalizeMode::Syntax,
    "http://h/a%2f%2e%2e%2fb",
    Ok("http://h/a%2F..%2Fb"),
  ),
  (NormalizeMode::Syntax, "http://h/a?", Ok("http://h/a?")),
  (NormalizeMode::Syntax, "http://h/a#", Ok("http://h/a#")),
  (
    NormalizeMode::Syntax,
    "http://%31.2.3.4/",
    Ok("http://1.2.3.4/"),
  ),
  (
    NormalizeMode::Syntax,
    "http://1.2.3.%34%2e/",
    Ok("http://1.2.3.4./"),
  ),
];

const APPENDIX_C_EQ_NORMALIZED_ROWS: [(NormalizeMode, &str, &str, bool); 25] = [
  // E1..E25 verbatim from Revision 2 Appendix C
  (NormalizeMode::Syntax, "s:/.//a", "s:/.//a", true),
  (NormalizeMode::Syntax, "s:/.//a", "s:/b/..//a", true),
  (NormalizeMode::Syntax, "s:/.//a", "s://a", false),
  (NormalizeMode::Syntax, "s:a", "s:/a", false),
  (NormalizeMode::Syntax, "s:a/..", "s:/", true),
  (NormalizeMode::Syntax, "http://h", "http://h/", false),
  (NormalizeMode::Scheme, "http://h", "http://h/", true),
  (NormalizeMode::Scheme, "foo://h", "foo://h/", true),
  (
    NormalizeMode::Scheme,
    "http://h:8080/",
    "http://h:08080/",
    false,
  ),
  (
    NormalizeMode::Scheme,
    "http://h:80/",
    "http://h:0080/",
    true,
  ),
  (
    NormalizeMode::Scheme,
    "http://h:80/",
    "https://h:80/",
    false,
  ),
  (NormalizeMode::Syntax, "http://h:/", "http://h/", false),
  (NormalizeMode::Scheme, "http://h:/", "http://h/", true),
  (NormalizeMode::Scheme, "http://@h/", "http://h/", false),
  (
    NormalizeMode::Syntax,
    "http://[::1]/",
    "http://[0:0:0:0:0:0:0:1]/",
    false,
  ),
  (
    NormalizeMode::Syntax,
    "http://H/%7e?%7E#%7e",
    "http://h/~?~#~",
    true,
  ),
  (NormalizeMode::Syntax, "http://h/a?", "http://h/a", false),
  (NormalizeMode::Syntax, "http://h/a#", "http://h/a", false),
  (NormalizeMode::Syntax, "http://h/A", "http://h/a", false),
  (NormalizeMode::Syntax, "http://U@h/", "http://u@h/", false),
  (
    NormalizeMode::Syntax,
    "http://h/a/b/../c/./d",
    "http://h/a/c/d",
    true,
  ),
  (
    NormalizeMode::Syntax,
    "http://h/a/%2e%2E/b",
    "http://h/b",
    true,
  ),
  (
    NormalizeMode::Syntax,
    "http://h/a%2fb",
    "http://h/a/b",
    false,
  ),
  (
    NormalizeMode::Syntax,
    "http://h/a/b/..",
    "http://h/a/",
    true,
  ),
  (
    NormalizeMode::Syntax,
    "http://h/a/b/..",
    "http://h/a",
    false,
  ),
];

#[test]
fn normalize_appendix_c_and_section_4_2_vectors() {
  for (idx, (mode, input, want)) in APPENDIX_C_NORMALIZATION_ROWS.iter().enumerate() {
    let want_host = match idx + 1 {
      30 => Some(ExpectedHost::Ipv6("::ffff:1.2.3.4")),
      31 => Some(ExpectedHost::IpvFuture("v1.abc")),
      44 => Some(ExpectedHost::Ipv4("1.2.3.4")),
      45 => Some(ExpectedHost::RegName("1.2.3.4.")),
      _ => None,
    };
    check_normalize_case(*mode, input, *want, want_host);
  }

  for &(mode, a_str, b_str, want) in &APPENDIX_C_EQ_NORMALIZED_ROWS {
    let a = Uri::parse(a_str).unwrap_or_else(|e| panic!("{a_str:?}: {e}"));
    let b = Uri::parse(b_str).unwrap_or_else(|e| panic!("{b_str:?}: {e}"));
    assert_eq!(
      a.eq_normalized(&b, mode),
      want,
      "{mode:?} {a_str:?} vs {b_str:?}"
    );
    assert_eq!(
      b.eq_normalized(&a, mode),
      want,
      "{mode:?} {b_str:?} vs {a_str:?}"
    );
  }

  // §4.2 verbatim examples
  let ex_a = Uri::parse("example://a/b/c/%7Bfoo%7D").unwrap();
  let ex_b = Uri::parse("eXAMPLE://a/./b/../b/%63/%7bfoo%7d").unwrap();
  check_normalize_case(
    NormalizeMode::Syntax,
    ex_a.as_str(),
    Ok("example://a/b/c/%7Bfoo%7D"),
    None,
  );
  check_normalize_case(
    NormalizeMode::Syntax,
    ex_b.as_str(),
    Ok("example://a/b/c/%7Bfoo%7D"),
    None,
  );
  assert!(ex_a.eq_normalized(&ex_b, NormalizeMode::Syntax));
  assert!(ex_b.eq_normalized(&ex_a, NormalizeMode::Syntax));

  check_normalize_case(
    NormalizeMode::Syntax,
    "HTTP://www.EXAMPLE.com/",
    Ok("http://www.example.com/"),
    None,
  );

  let example_forms = [
    "http://example.com",
    "http://example.com/",
    "http://example.com:/",
    "http://example.com:80/",
  ];
  for form in example_forms {
    check_normalize_case(NormalizeMode::Scheme, form, Ok("http://example.com/"), None);
  }
  for a_str in example_forms {
    let a = Uri::parse(a_str).unwrap();
    for b_str in example_forms {
      let b = Uri::parse(b_str).unwrap();
      assert!(a.eq_normalized(&b, NormalizeMode::Scheme));
    }
  }

  let root = Uri::parse("http://example.com/").unwrap();
  let q_empty = Uri::parse("http://example.com/?").unwrap();
  let f_empty = Uri::parse("http://example.com/#").unwrap();
  check_normalize_case(
    NormalizeMode::Scheme,
    q_empty.as_str(),
    Ok("http://example.com/?"),
    None,
  );
  check_normalize_case(
    NormalizeMode::Scheme,
    f_empty.as_str(),
    Ok("http://example.com/#"),
    None,
  );
  assert!(!q_empty.eq_normalized(&root, NormalizeMode::Scheme));
  assert!(!f_empty.eq_normalized(&root, NormalizeMode::Scheme));

  let smith_forms = [
    "http://example.com:80/~smith/home.html",
    "http://EXAMPLE.com/%7Esmith/home.html",
    "http://EXAMPLE.com:/%7esmith/home.html",
  ];
  for form in smith_forms {
    check_normalize_case(
      NormalizeMode::Scheme,
      form,
      Ok("http://example.com/~smith/home.html"),
      None,
    );
  }
  for a_str in smith_forms {
    let a = Uri::parse(a_str).unwrap();
    for b_str in smith_forms {
      let b = Uri::parse(b_str).unwrap();
      assert!(a.eq_normalized(&b, NormalizeMode::Scheme));
    }
  }

  check_normalize_case(NormalizeMode::Scheme, "ws://H:080", Ok("ws://h/"), None);
  check_normalize_case(
    NormalizeMode::Scheme,
    "wss://H:443/p",
    Ok("wss://h/p"),
    None,
  );
  check_normalize_case(
    NormalizeMode::Syntax,
    "http://%31%32%37%2e%30%2e%30%2e%31/",
    Ok("http://127.0.0.1/"),
    Some(ExpectedHost::Ipv4("127.0.0.1")),
  );

  // resolve vs normalize on %2e%2e/g
  let base = Uri::parse("http://a/b/c").unwrap();
  let r = UriRef::parse("%2e%2e/g").unwrap();
  let mut res_buf = [0u8; 32];
  let resolved = base.resolve_into(r, &mut res_buf).unwrap();
  assert_eq!(resolved.as_str(), "http://a/b/%2e%2e/g");
  let mut norm_buf = [0u8; 32];
  let normalized = resolved
    .normalize_into(NormalizeMode::Syntax, &mut norm_buf)
    .unwrap();
  assert_eq!(normalized.as_str(), "http://a/g");

  check_normalize_case(
    NormalizeMode::Syntax,
    "http://a/b/%2f../g",
    Ok("http://a/b/%2F../g"),
    None,
  );

  // F12 error precedence pin
  let u24 = Uri::parse("s:/.//a").unwrap();
  assert_eq!(
    u24.normalize_into(NormalizeMode::Syntax, &mut []).err(),
    Some(NormalizeError::AuthoritylessDoubleSlash)
  );
}

#[test]
fn endpoint_normalize_into_vectors() {
  let cases = [
    (
      "HTTP://Example.COM:080",
      "http://example.com/",
      Scheme::Http,
      80u16,
      "example.com",
      "/",
    ),
    (
      "https://EXAMPLE.com:443/a/%2e%2E/b%7e?k=%7e",
      "https://example.com/b~?k=~",
      Scheme::Https,
      443,
      "example.com",
      "/b~?k=~",
    ),
    (
      "ws://[::FFFF:1.2.3.4]:80/chat",
      "ws://[::ffff:1.2.3.4]/chat",
      Scheme::Ws,
      80,
      "::ffff:1.2.3.4",
      "/chat",
    ),
    ("WSS://H:8443", "wss://h:8443/", Scheme::Wss, 8443, "h", "/"),
    (
      "http://h:/?a=1",
      "http://h/?a=1",
      Scheme::Http,
      80,
      "h",
      "/?a=1",
    ),
  ];
  for (input, want, want_scheme, want_port, want_dial, want_target) in cases {
    let ep = Endpoint::parse(input).unwrap();
    let max_len = ep.normalized_max_len();
    for fill in [0x00u8, b'/'] {
      let mut out = vec![fill; max_len];
      let norm = ep.normalize_into(&mut out).unwrap();
      assert_eq!(norm.as_str(), want, "{input:?}");
      assert_eq!(norm.scheme(), want_scheme);
      assert_eq!(norm.port(), want_port);
      assert_eq!(norm.host_for_dial(), want_dial);
      assert_eq!(norm.request_target().to_string(), want_target);
      check_resolved_uri_invariants(norm.uri());
    }
    let mut short = vec![0x5Au8; max_len - 1];
    assert_eq!(
      ep.normalize_into(&mut short).unwrap_err(),
      BufferTooSmall {
        need: max_len,
        have: max_len - 1,
      }
    );
    assert!(short.iter().all(|&b| b == 0x5A));
  }
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn normalize_to_string_matches_appendix_c() {
  for &(mode, input, want) in &APPENDIX_C_NORMALIZATION_ROWS {
    let uri = Uri::parse(input).unwrap();
    assert_eq!(
      uri.normalize_to_string(mode).as_deref(),
      want.as_deref(),
      "{mode:?} {input:?}"
    );
  }
}
