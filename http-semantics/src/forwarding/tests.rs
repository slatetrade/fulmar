use super::*;
use crate::grammar::MAX_COMMENT_DEPTH;

// ── RFC 9110 §7.6.1: Connection ───────────────────────────────────────────────

// What belongs to a connection: the five names of RFC 9113 §8.2.2 on either
// side, `TE` by its value and never by what `Connection` lists, and any other
// field by what `Connection` lists.
#[test]
fn what_belongs_to_a_connection() {
  const SIDES: [MessageSide; 2] = [MessageSide::Request, MessageSide::Response];
  const NONE: [&[u8]; 0] = [];

  for side in SIDES {
    for name in [
      "connection",
      "CONNECTION",
      "Connection",
      "proxy-connection",
      "PROXY-CONNECTION",
      "Proxy-Connection",
      "keep-alive",
      "KEEP-ALIVE",
      "Keep-Alive",
      "transfer-encoding",
      "TRANSFER-ENCODING",
      "Transfer-Encoding",
      "upgrade",
      "UPGRADE",
      "Upgrade",
    ] {
      assert!(
        is_connection_specific(side, name, b"x", NONE),
        "{side:?} {name}"
      );
    }
    // As long as one of the five, and none of them.
    for name in [
      "expires",
      "user-agent",
      "accept-encodings",
      "transfer-encodinh",
      "x-long-name-for-a-field",
      "a",
      "",
    ] {
      assert!(
        !is_connection_specific(side, name, b"x", NONE),
        "{side:?} {name}"
      );
    }
  }

  for name in ["te", "TE", "Te"] {
    for (value, stays) in [
      (b"trailers".as_slice(), true),
      (b" \tTrailers ", true),
      (b"TRAILERS", true),
      (b"gzip", false),
      (b"trailers, gzip", false),
      (b"trailers;q=0.5", false),
      (b"", false),
    ] {
      for connection in [&NONE[..], &[b"TE"], &[b"close, te"]] {
        let connection = connection.iter().copied();
        assert_eq!(
          is_connection_specific(MessageSide::Request, name, value, connection.clone()),
          !stays,
          "{name}: {value:?}"
        );
        assert!(
          is_connection_specific(MessageSide::Response, name, value, connection),
          "{name}: {value:?}"
        );
      }
    }
  }

  for side in SIDES {
    for (connection, listed) in [
      (&[b"x-hop".as_slice()][..], true),
      (&[b"X-HOP"], true),
      (&[b"close, x-hop"], true),
      (&[b"close", b"x-hop"], true),
      (&[b", ,\tx-hop ,"], true),
      (&[b"x-ho"], false),
      (&[b"x-hop-2"], false),
      (&[b"x hop"], false),
      (&[b"close"], false),
      (&[b""], false),
      (&NONE, false),
    ] {
      for name in ["x-hop", "X-HOP", "X-Hop"] {
        assert_eq!(
          is_connection_specific(side, name, b"1", connection.iter().copied()),
          listed,
          "{side:?} {name}: {connection:?}"
        );
      }
      // What it lists besides says nothing about another field.
      assert!(!is_connection_specific(
        side,
        "accept",
        b"*/*",
        connection.iter().copied()
      ));
    }
  }
}

// ── RFC 9110 §7.6.2: Max-Forwards ─────────────────────────────────────────────

// `Max-Forwards = 1*DIGIT`, read as the decimal count §7.6.2 makes it. RFC 9110
// prints no example value, so these are the grammar's own shapes: zero, a
// count, leading zeros that change nothing, and the largest count a `u64`
// holds.
#[test]
fn max_forwards_reads_its_decimal_count() {
  assert_eq!(parse_max_forwards(b"0"), Ok(MaxForwardsValue::Count(0)));
  assert_eq!(parse_max_forwards(b"10"), Ok(MaxForwardsValue::Count(10)));
  assert_eq!(parse_max_forwards(b"007"), Ok(MaxForwardsValue::Count(7)));
  assert_eq!(
    parse_max_forwards(b"18446744073709551615"),
    Ok(MaxForwardsValue::Count(u64::MAX))
  );
  assert_eq!(
    parse_max_forwards(b"0000000000000000000000000018446744073709551615"),
    Ok(MaxForwardsValue::Count(u64::MAX))
  );
}

// One past the largest count, and far past it, is grammatical: `1*DIGIT` has no
// bound, so it is a value of its own and no error, and never a clamp to the
// largest count.
#[test]
fn an_overflowing_max_forwards_is_above_u64_not_an_error() {
  let long = "9".repeat(4096);
  for value in [
    b"18446744073709551616".as_slice(),
    b"99999999999999999999",
    b"340282366920938463463374607431768211456",
    long.as_bytes(),
  ] {
    assert_eq!(
      parse_max_forwards(value),
      Ok(MaxForwardsValue::AboveU64),
      "{value:?}"
    );
  }
}

// What `1*DIGIT` does not admit: no digit at all, a sign, whitespace the caller
// should have trimmed, a digit run with a non-digit inside it, and the comma two
// `Max-Forwards` field lines join into, which RFC 9110 §5.2 makes one value.
#[test]
fn a_max_forwards_that_is_not_digits_is_refused() {
  for value in [
    b"".as_slice(),
    b"+1",
    b"-1",
    b" 1",
    b"1 ",
    b"1a",
    b"0x10",
    b"1,2",
    b"\xd9\xa1",
  ] {
    assert_eq!(
      parse_max_forwards(value),
      Err(MaxForwardsError::NotDigits),
      "{value:?}"
    );
  }
}

// RFC 9110 §7.6.2 for a received zero: "If the received value is zero (0), the
// intermediary MUST NOT forward the request; instead, the intermediary MUST
// respond as the final recipient." For TRACE and OPTIONS, the two methods the
// section names, and not for any other: "A recipient MAY ignore a Max-Forwards
// header field received with any other request methods."
#[test]
fn a_zero_max_forwards_stops_trace_and_options_alone() {
  assert_eq!(
    MaxForwards::decide("TRACE", MaxForwardsValue::Count(0), 10),
    MaxForwards::RespondAsFinal
  );
  assert_eq!(
    MaxForwards::decide("OPTIONS", MaxForwardsValue::Count(0), 10),
    MaxForwards::RespondAsFinal
  );
  for method in ["GET", "POST", "CONNECT", "HEAD", "PROPFIND"] {
    assert_eq!(
      MaxForwards::decide(method, MaxForwardsValue::Count(0), 10),
      MaxForwards::MayIgnore,
      "{method}"
    );
  }
  // RFC 9110 §9.1: "The method token is case-sensitive", so these are not the
  // methods §7.6.2 names.
  for method in ["trace", "Trace", "options", "OPTION", ""] {
    assert_eq!(
      MaxForwards::decide(method, MaxForwardsValue::Count(0), 10),
      MaxForwards::MayIgnore,
      "{method}"
    );
  }
}

// RFC 9110 §7.6.2 for a count above zero: forward, carrying "the lesser of a)
// the received value decremented by one (1) or b) the recipient's maximum
// supported value for Max-Forwards." Below the maximum the decrement wins; above
// it the maximum clamps; at the boundary the two agree; and a maximum of zero
// forwards a request no further recipient may forward again.
#[test]
fn a_counted_max_forwards_forwards_the_lesser_of_its_decrement_and_the_maximum() {
  for method in ["TRACE", "OPTIONS"] {
    for (received, maximum, forwarded) in [
      (1, 10, 0),
      (3, 10, 2),
      (10, 10, 9),
      (11, 10, 10),
      (12, 10, 10),
      (u64::MAX, 10, 10),
      (u64::MAX, u64::MAX, u64::MAX - 1),
      (5, 0, 0),
    ] {
      assert_eq!(
        MaxForwards::decide(method, MaxForwardsValue::Count(received), maximum),
        MaxForwards::Forward(forwarded),
        "{method} {received} {maximum}"
      );
    }
  }
  // Another method is still not governed, however large its count.
  assert_eq!(
    MaxForwards::decide("GET", MaxForwardsValue::Count(12), 10),
    MaxForwards::MayIgnore
  );
}

// A value above `u64::MAX` forwards with the recipient's maximum, whatever it
// is: the received value decremented by one is at least `u64::MAX`, which is at
// least the maximum, so the lesser of the two is the maximum.
#[test]
fn an_above_u64_max_forwards_forwards_with_the_maximum() {
  for method in ["TRACE", "OPTIONS"] {
    for maximum in [0, 10, u64::MAX] {
      assert_eq!(
        MaxForwards::decide(method, MaxForwardsValue::AboveU64, maximum),
        MaxForwards::Forward(maximum),
        "{method} {maximum}"
      );
    }
  }
  assert_eq!(
    MaxForwards::decide("GET", MaxForwardsValue::AboveU64, 10),
    MaxForwards::MayIgnore
  );
}

// ── RFC 9110 §7.6.3: Via ──────────────────────────────────────────────────────

/// The next item of `walk`, which has to be a member.
#[track_caller]
fn next_member<'a>(
  walk: &mut impl Iterator<Item = Result<ViaMember<'a>, ViaError>>,
) -> ViaMember<'a> {
  match walk.next() {
    Some(Ok(member)) => member,
    other => panic!("expected a Via member, got {other:?}"),
  }
}

// RFC 9110 §7.6.3's three examples, verbatim: the field a request carries
// after an HTTP/1.0 user agent's proxy and a public proxy forwarded it, and a
// chain before and after an intermediary collapsed members with identical
// protocols. Every member writes a version alone — "For brevity, the
// protocol-name is omitted when the received protocol is HTTP." — and none
// writes a port or a comment.
#[test]
fn the_rfcs_via_examples_read_member_by_member() {
  for (value, expected) in [
    (
      b"1.0 fred, 1.1 p.example.net".as_slice(),
      &[("1.0", "fred"), ("1.1", "p.example.net")][..],
    ),
    (
      b"1.0 ricky, 1.1 ethel, 1.1 fred, 1.0 lucy",
      &[
        ("1.0", "ricky"),
        ("1.1", "ethel"),
        ("1.1", "fred"),
        ("1.0", "lucy"),
      ],
    ),
    (
      b"1.0 ricky, 1.1 mertz, 1.0 lucy",
      &[("1.0", "ricky"), ("1.1", "mertz"), ("1.0", "lucy")],
    ),
  ] {
    let mut walk = via([value]);
    for &(version, pseudonym) in expected {
      let member = next_member(&mut walk);
      assert_eq!(member.protocol_name(), None, "{value:?}");
      assert_eq!(member.protocol_version(), version, "{value:?}");
      assert_eq!(member.pseudonym(), pseudonym, "{value:?}");
      assert_eq!(member.port(), None, "{value:?}");
      assert_eq!(member.comment(), None, "{value:?}");
    }
    assert!(walk.next().is_none(), "{value:?}");
  }
}

// Every part a member may write: a `protocol-name` in front of its version, a
// `port` behind the `pseudonym`, and a comment behind `RWS`. Then the member
// without the protocol name beside one with it, a port of no digits — RFC
// 3986's `port = *DIGIT` — and an IPv4 address, which is a `token` and so a
// `pseudonym`.
#[test]
fn a_via_member_reads_its_protocol_port_and_comment() {
  let mut walk = via([b"HTTP/1.1 proxy.example:8080 (Squid/6.6)".as_slice()]);
  let member = next_member(&mut walk);
  assert_eq!(member.protocol_name(), Some("HTTP"));
  assert_eq!(member.protocol_version(), "1.1");
  assert_eq!(member.pseudonym(), "proxy.example");
  assert_eq!(member.port(), Some("8080"));
  assert_eq!(member.comment(), Some(b"(Squid/6.6)".as_slice()));
  assert!(walk.next().is_none());

  let mut walk = via([b"QUIC/1 relay, 1 relay, 1.1 192.0.2.1:\t, 2 gw:443".as_slice()]);
  let named = next_member(&mut walk);
  assert_eq!(
    (named.protocol_name(), named.protocol_version()),
    (Some("QUIC"), "1")
  );
  let unnamed = next_member(&mut walk);
  assert_eq!(
    (unnamed.protocol_name(), unnamed.protocol_version()),
    (None, "1")
  );
  assert_eq!(unnamed.pseudonym(), named.pseudonym());
  let address = next_member(&mut walk);
  assert_eq!(address.pseudonym(), "192.0.2.1");
  assert_eq!(address.port(), Some(""));
  let gateway = next_member(&mut walk);
  assert_eq!(
    (
      gateway.protocol_version(),
      gateway.pseudonym(),
      gateway.port()
    ),
    ("2", "gw", Some("443"))
  );
  assert!(walk.next().is_none());
}

// A comment is read to its own close by the §5.6.5 reader, so a nested comment
// is part of it, an escaped `)` closes nothing, and a comma inside it is text
// rather than the list's separator: the member behind it is still found where
// it is.
#[test]
fn a_via_comment_nests_escapes_and_holds_commas() {
  let field: &[u8] = b"1.1 proxy (Squid (Ubuntu) a\\)b, c), 1.0 fred";
  let mut walk = via([field]);
  let member = next_member(&mut walk);
  assert_eq!(member.pseudonym(), "proxy");
  assert_eq!(
    member.comment(),
    Some(b"(Squid (Ubuntu) a\\)b, c)".as_slice())
  );
  assert_eq!(next_member(&mut walk).pseudonym(), "fred");
  assert!(walk.next().is_none());
}

// RFC 9110 §5.2 makes the field lines one list, so members on several lines
// are read in order, the empty elements between and around them are ignored,
// and an empty line is one more empty element. `Via = #( … )` admits a field
// that names no member at all.
#[test]
fn via_is_one_list_across_its_field_lines() {
  let lines: [&[u8]; 4] = [
    b"1.0 fred",
    b"",
    b" , 1.1 p.example.net ,",
    b"HTTP/2 edge (cache)",
  ];
  let mut walk = via(lines);
  assert_eq!(next_member(&mut walk).pseudonym(), "fred");
  assert_eq!(next_member(&mut walk).pseudonym(), "p.example.net");
  let last = next_member(&mut walk);
  assert_eq!(
    (
      last.protocol_name(),
      last.protocol_version(),
      last.pseudonym()
    ),
    (Some("HTTP"), "2", "edge")
  );
  assert_eq!(last.comment(), Some(b"(cache)".as_slice()));
  assert!(walk.next().is_none());

  assert!(via([b"".as_slice()]).next().is_none());
  assert!(via([b" , ,".as_slice()]).next().is_none());
  let no_line: [&[u8]; 0] = [];
  assert!(via(no_line).next().is_none());
}

// What `received-protocol RWS received-by [ RWS comment ]` does not admit, each
// refused as no member and the walk latched behind it: a version received by
// no one, a protocol-name with no version, a missing `RWS` — a vertical tab is
// none — a received-by that is no `token`, which a bracketed IPv6 literal is
// not under RFC 9110's grammar, a port that is not digits, a comment with no
// `RWS` in front of it, a second comment, a stray token, and a comment where
// the member should begin.
#[test]
fn a_via_member_that_is_not_one_is_refused() {
  for value in [
    b"1.1".as_slice(),
    b"1.1 ",
    b"fred",
    b"HTTP/ 1.1 fred",
    b"HTTP/1.1",
    b"1.1\x0bfred",
    b"1.1 [2001:db8::1]",
    b"1.1 fred:80x",
    b"1.1 fred:-1",
    b"1.1 fred(c)",
    b"1.1 fred (c) (d)",
    b"1.1 fred x",
    b"(c) 1.1 fred",
  ] {
    let mut walk = via([value, b"1.0 behind"]);
    assert!(
      matches!(walk.next(), Some(Err(ViaError::NotAMember))),
      "{value:?}"
    );
    assert!(walk.next().is_none(), "{value:?}: the walk read on");
  }

  // The latch holds behind a member that did read, too.
  let mut walk = via([b"1.1 fred, ,1.0".as_slice()]);
  assert_eq!(next_member(&mut walk).pseudonym(), "fred");
  assert!(matches!(walk.next(), Some(Err(ViaError::NotAMember))));
  assert!(walk.next().is_none());
}

// A comment that does not read is the comment's own fault, carried whole: one
// still open where the LAST line ends, a CTL inside, and one nested past the
// reader's bound. One still open where another line follows is not that, since
// RFC 9110 §5.2's comma may continue it, and is reported as the limit it is.
#[test]
fn a_via_comment_that_does_not_read_is_reported_for_its_reason() {
  for (lines, want) in [
    (
      &[b"1.1 fred (a".as_slice()][..],
      ViaError::Comment(CommentError::Unterminated),
    ),
    (
      &[b"1.1 fred (a\\"],
      ViaError::Comment(CommentError::Unterminated),
    ),
    (
      &[b"1.1 fred (a\x01)"],
      ViaError::Comment(CommentError::InvalidOctet),
    ),
    (&[b"1.1 fred (a", b"b)"], ViaError::CommentSpansFieldLines),
    (&[b"1.1 fred (a\\", b")"], ViaError::CommentSpansFieldLines),
  ] {
    let mut walk = via(lines.iter().copied());
    assert_eq!(walk.next().map(Result::err), Some(Some(want)), "{lines:?}");
    assert!(walk.next().is_none(), "{lines:?}");
  }

  // `MAX_COMMENT_DEPTH` levels read; one more is the depth bound's refusal.
  let mut deep = [b')'; 9 + 2 * (MAX_COMMENT_DEPTH + 1)];
  deep[..9].copy_from_slice(b"1.1 fred ");
  deep[9..9 + MAX_COMMENT_DEPTH].fill(b'(');
  let at_limit = &deep[..9 + 2 * MAX_COMMENT_DEPTH];
  let member = next_member(&mut via([at_limit]));
  assert_eq!(
    member.comment().map(<[u8]>::len),
    Some(2 * MAX_COMMENT_DEPTH)
  );
  deep[9 + MAX_COMMENT_DEPTH] = b'(';
  assert_eq!(
    via([&deep[..]]).next().map(Result::err),
    Some(Some(ViaError::Comment(CommentError::TooDeep)))
  );
}

// A `ViaMember` holds the host a message was received by, which RFC 9110
// §17.12 asks a proxy at a firewall to guard, and a comment naming software.
// `Debug` of one prints the protocol, which is `token`s and names no host, and
// the lengths of the rest.
#[test]
fn debug_of_a_via_member_prints_its_protocol_and_no_host_or_comment() {
  use crate::debug_probe::{Rendered, assert_withholds_all};

  let field: &[u8] = b"HTTP/1.1 HOST-MARKER:8080 (COMMENT-MARKER)";
  let member = next_member(&mut via([field]));
  assert_withholds_all(&member, field, &["HOST-MARKER", "COMMENT-MARKER"]);
  assert_eq!(
    Rendered::debug(&member).as_str(),
    "ViaMember { protocol_name: Some(\"HTTP\"), protocol_version: \"1.1\", \
     pseudonym_len: 11, port_len: Some(4), comment_len: Some(16) }"
  );
}
