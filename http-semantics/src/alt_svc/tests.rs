use super::*;

#[track_caller]
fn next_service<'a>(
  walk: &mut impl Iterator<Item = Result<AltSvc<'a>, AltSvcError>>,
) -> Alternative<'a> {
  match walk.next() {
    Some(Ok(AltSvc::Service(alt))) => alt,
    other => panic!("expected AltSvc::Service, got {other:?}"),
  }
}

#[test]
fn the_examples_of_the_rfc() {
  // RFC 7838 §3: same host, port 8000, default ma (86,400), no persist.
  let mut walk = alt_svc([b"h2=\":8000\"".as_slice()]);
  let a = next_service(&mut walk);
  assert_eq!(a.protocol(), b"h2");
  assert!(a.is_at("example.com"));
  assert!(a.is_at("other.example"));
  assert_eq!(a.port(), 8000);
  assert_eq!(a.max_age(), 86_400);
  assert!(!a.persist());
  assert!(walk.next().is_none());

  // RFC 7838 §3: different host and port.
  let mut walk = alt_svc([b"h2=\"new.example.org:80\"".as_slice()]);
  let a = next_service(&mut walk);
  assert_eq!(a.protocol(), b"h2");
  assert!(a.is_at("new.example.org"));
  assert!(a.is_at("NEW.EXAMPLE.ORG"));
  assert!(!a.is_at("example.org"));
  assert_eq!(a.port(), 80);
  assert_eq!(a.max_age(), 86_400);
  assert!(!a.persist());
  assert!(walk.next().is_none());

  // RFC 7838 §3: multiple alternatives in preference order.
  let mut walk = alt_svc([b"h2=\"alt.example.com:8000\", h2=\":443\"".as_slice()]);
  let first = next_service(&mut walk);
  assert_eq!(first.protocol(), b"h2");
  assert!(first.is_at("alt.example.com"));
  assert!(!first.is_at("example.com"));
  assert_eq!(first.port(), 8000);
  assert_eq!(first.max_age(), 86_400);
  assert!(!first.persist());
  let second = next_service(&mut walk);
  assert_eq!(second.protocol(), b"h2");
  assert!(second.is_at("example.com"));
  assert_eq!(second.port(), 443);
  assert_eq!(second.max_age(), 86_400);
  assert!(!second.persist());
  assert!(walk.next().is_none());

  // RFC 7838 §3: explicit ma and persist=1.
  let mut walk = alt_svc([b"h2=\":443\"; ma=2592000; persist=1".as_slice()]);
  let a = next_service(&mut walk);
  assert_eq!(a.protocol(), b"h2");
  assert!(a.is_at("example.com"));
  assert_eq!(a.port(), 443);
  assert_eq!(a.max_age(), 2_592_000);
  assert!(a.persist());
  assert!(walk.next().is_none());

  // RFC 7838 §3: clear.
  let mut walk = alt_svc([b"clear".as_slice()]);
  assert!(matches!(walk.next(), Some(Ok(AltSvc::Clear))));
  assert!(walk.next().is_none());

  // RFC 7838 §3.1: caching example with ma=60, and ma=3600.
  let mut walk = alt_svc([b"h2=\":8000\"; ma=60".as_slice()]);
  let a = next_service(&mut walk);
  assert_eq!(a.protocol(), b"h2");
  assert!(a.is_at("example.com"));
  assert_eq!(a.port(), 8000);
  assert_eq!(a.max_age(), 60);
  assert!(!a.persist());
  assert!(walk.next().is_none());

  let mut walk = alt_svc([b"h2=\":443\"; ma=3600".as_slice()]);
  let a = next_service(&mut walk);
  assert_eq!(a.protocol(), b"h2");
  assert!(a.is_at("example.com"));
  assert_eq!(a.port(), 443);
  assert_eq!(a.max_age(), 3600);
  assert!(!a.persist());
  assert!(walk.next().is_none());
}

#[test]
fn what_is_not_an_alternative() {
  for (lines, want) in [
    // Neither `clear` nor `token "=" quoted-string`, or bad parameter/delimiter.
    (&[b"h3".as_slice()][..], AltSvcError::NotAMember),
    (&[b"h3=:443"], AltSvcError::NotAMember),
    (&[b"h3 =\":443\""], AltSvcError::NotAMember),
    (&[b"h3= \":443\""], AltSvcError::NotAMember),
    (&[b"=\":443\""], AltSvcError::NotAMember),
    (&[b"h/3=\":443\""], AltSvcError::NotAMember),
    (&[b"\"h3\"=\":443\""], AltSvcError::NotAMember),
    (&[b"h3=\":443\" extra"], AltSvcError::NotAMember),
    (&[b"clear; ma=60"], AltSvcError::NotAMember),
    (&[b"clear extra"], AltSvcError::NotAMember),
    (&[b"h3=\":443\";"], AltSvcError::NotAMember),
    (&[b"h3=\":443\"; ma"], AltSvcError::NotAMember),
    (&[b"h3=\":443\"; ma="], AltSvcError::NotAMember),
    (&[b"h3=\":443\"; ma = 60"], AltSvcError::NotAMember),
    (&[b"h3=\":443\"; =1"], AltSvcError::NotAMember),
    // Authority without a port, port 0, above 65,535, or malformed brackets.
    (&[b"h3=\"\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"example.com\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"example.com:\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\":\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\":0\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"example.com:0\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\":000\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\":65536\""], AltSvcError::InvalidAuthority),
    (
      &[b"h3=\":99999999999999999999\""],
      AltSvcError::InvalidAuthority,
    ),
    (&[b"h3=\":443x\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"[::1]\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"[::1\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"[]:443\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"[::1]x:443\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"::1:443\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"a[b]:443\""], AltSvcError::InvalidAuthority),
    (&[b"h3=\"[[::1]]:443\""], AltSvcError::InvalidAuthority),
    // `ma` that is no number.
    (&[b"h3=\":443\"; ma=abc"], AltSvcError::InvalidMaxAge),
    (&[b"h3=\":443\"; ma=-1"], AltSvcError::InvalidMaxAge),
    (&[b"h3=\":443\"; ma=+1"], AltSvcError::InvalidMaxAge),
    (&[b"h3=\":443\"; ma=\"\""], AltSvcError::InvalidMaxAge),
    (&[b"h3=\":443\"; ma=\"12x\""], AltSvcError::InvalidMaxAge),
    (&[b"h3=\":443\"; ma=60; ma=bad"], AltSvcError::InvalidMaxAge),
    // Quoted string not closed on its line, including when another line follows.
    (&[b"h3=\":443"], AltSvcError::UnterminatedString),
    (&[b"h3=\":443\\\""], AltSvcError::UnterminatedString),
    (&[b"h3=\":443", b"\""], AltSvcError::UnterminatedString),
    (
      &[b"h3=\":443\"; x=\"unclosed"],
      AltSvcError::UnterminatedString,
    ),
    (
      &[b"h3=\":443\"; x=\"unclosed", b"rest\""],
      AltSvcError::UnterminatedString,
    ),
    // Forbidden byte inside a quoted-string.
    (&[b"h3=\":443\x00\""], AltSvcError::NotAMember),
    (&[b"h3=\":443\"; x=\"\x7f\""], AltSvcError::NotAMember),
  ] {
    let mut walk = alt_svc(lines.iter().copied());
    assert_eq!(walk.next().and_then(Result::err), Some(want), "{lines:?}");
    assert!(walk.next().is_none(), "{lines:?}: walk continued after err");
  }

  // Members before an error are yielded; nothing after the error is yielded.
  let mut walk = alt_svc([b"h3=\":443\", h2=\":8443\", bad, h3=\":9443\"".as_slice()]);
  let a = next_service(&mut walk);
  assert_eq!((a.protocol(), a.port()), (b"h3".as_slice(), 443));
  let b = next_service(&mut walk);
  assert_eq!((b.protocol(), b.port()), (b"h2".as_slice(), 8443));
  assert_eq!(
    walk.next().and_then(Result::err),
    Some(AltSvcError::NotAMember)
  );
  assert!(walk.next().is_none());

  // Same across multiple header lines.
  let mut walk = alt_svc([b"h3=\":443\"".as_slice(), b"h2=\":0\"", b"h3=\":8443\""]);
  let a = next_service(&mut walk);
  assert_eq!((a.protocol(), a.port()), (b"h3".as_slice(), 443));
  assert_eq!(
    walk.next().and_then(Result::err),
    Some(AltSvcError::InvalidAuthority)
  );
  assert!(walk.next().is_none());
}

#[test]
fn clear_beside_others() {
  // In front.
  let mut walk = alt_svc([b"clear, h3=\":443\"".as_slice()]);
  assert!(matches!(walk.next(), Some(Ok(AltSvc::Clear))));
  let a = next_service(&mut walk);
  assert_eq!((a.protocol(), a.port()), (b"h3".as_slice(), 443));
  assert!(walk.next().is_none());

  // Behind.
  let mut walk = alt_svc([b"h3=\":443\", clear".as_slice()]);
  let a = next_service(&mut walk);
  assert_eq!((a.protocol(), a.port()), (b"h3".as_slice(), 443));
  assert!(matches!(walk.next(), Some(Ok(AltSvc::Clear))));
  assert!(walk.next().is_none());

  // In a second line (and in the first line before a second).
  let mut walk = alt_svc([b"h3=\":443\"".as_slice(), b"clear"]);
  assert_eq!(next_service(&mut walk).port(), 443);
  assert!(matches!(walk.next(), Some(Ok(AltSvc::Clear))));
  assert!(walk.next().is_none());

  let mut walk = alt_svc([b"clear".as_slice(), b"h3=\":8443\""]);
  assert!(matches!(walk.next(), Some(Ok(AltSvc::Clear))));
  assert_eq!(next_service(&mut walk).port(), 8443);
  assert!(walk.next().is_none());

  // `Clear` with a capital is an error.
  for bad in [b"Clear".as_slice(), b"CLEAR", b"cLear"] {
    let mut walk = alt_svc([bad, b"h3=\":443\""]);
    assert_eq!(
      walk.next().and_then(Result::err),
      Some(AltSvcError::NotAMember),
      "{bad:?}"
    );
    assert!(walk.next().is_none());
  }
}

#[test]
fn empty_elements_unknown_parameters_and_ma_rules() {
  // Empty lines and empty list elements are skipped.
  let mut walk = alt_svc([
    b"".as_slice(),
    b" , , ",
    b" , h3=\":443\"; foo=\"a, b; ma=1\\\"c\"; MA=120; ma=999; Persist=1; bar=baz , ,",
    b"h2=\":8443\"; ma=999999999999999999999999999999; persist=0",
    b"h3-29=\":443\"; ma=\"0\"; persist=2",
  ]);

  let first = next_service(&mut walk);
  assert_eq!(first.protocol(), b"h3");
  assert_eq!(first.port(), 443);
  assert_eq!(first.max_age(), 120);
  assert!(first.persist());

  let second = next_service(&mut walk);
  assert_eq!(second.protocol(), b"h2");
  assert_eq!(second.port(), 8443);
  assert_eq!(second.max_age(), u64::MAX);
  assert!(!second.persist());

  let third = next_service(&mut walk);
  assert_eq!(third.protocol(), b"h3-29");
  assert_eq!(third.port(), 443);
  assert_eq!(third.max_age(), 0);
  assert!(!third.persist());

  assert!(walk.next().is_none());
}

#[test]
fn ipv6_and_escaped_authorities() {
  let mut walk = alt_svc([
    b"h3=\"[2001:DB8::1]:8443\"".as_slice(),
    b"h3=\"\\[2001\\:db8\\:\\:1\\]\\:\\4\\4\\3\"",
    b"h3=\"ex\\ample\\.COM\\:8080\"",
    b"h3=\"\\:443\"; persist=\"\\1\"",
  ]);

  let a = next_service(&mut walk);
  assert!(a.is_at("2001:db8::1"));
  assert!(a.is_at("2001:DB8::1"));
  assert!(!a.is_at("[2001:db8::1]"));
  assert!(!a.is_at("2001:db8::2"));
  assert_eq!(a.port(), 8443);

  let b = next_service(&mut walk);
  assert!(b.is_at("2001:db8::1"));
  assert_eq!(b.port(), 443);

  let c = next_service(&mut walk);
  assert!(c.is_at("example.com"));
  assert!(c.is_at("EXAMPLE.COM"));
  assert!(!c.is_at("other.com"));
  assert_eq!(c.port(), 8080);

  let d = next_service(&mut walk);
  assert!(d.is_at("any.host"));
  assert_eq!(d.port(), 443);
  assert!(d.persist());

  assert!(walk.next().is_none());
}

#[test]
fn brackets_only_around_ipv6_addresses() {
  for bad in [
    b"h3=\"[example.com]:8443\"".as_slice(),
    b"h3=\"[127.0.0.1]:8443\"",
    b"h3=\"[v1.fe80::1]:8443\"",
    b"h3=\"[2001:db8::g]:8443\"",
    b"h3=\"[1:2:3:4:5:6:7:8:9]:8443\"",
    b"h3=\"[ex\\ample.com]:8443\"",
  ] {
    let mut walk = alt_svc([bad]);
    assert_eq!(
      walk.next().and_then(Result::err),
      Some(AltSvcError::InvalidAuthority),
      "expected InvalidAuthority for {:?}",
      core::str::from_utf8(bad)
    );
    assert!(walk.next().is_none());
  }

  for good in [
    (b"h3=\"[::1]:8443\"".as_slice(), "::1"),
    (b"h3=\"[::ffff:192.0.2.1]:8443\"", "::ffff:192.0.2.1"),
    (
      b"h3=\"[ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255]:8443\"",
      "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255",
    ),
  ] {
    let mut walk = alt_svc([good.0]);
    let svc = next_service(&mut walk);
    assert!(svc.is_at(good.1), "expected match for {}", good.1);
    assert_eq!(svc.port(), 8443);
    assert!(walk.next().is_none());
  }
}
