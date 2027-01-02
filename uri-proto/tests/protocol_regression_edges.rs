#![forbid(unsafe_code)]

use std::{
  fmt::Write as _,
  time::{Duration, Instant},
};
use uri_proto::{
  Authority, Endpoint, EndpointErrorKind, Host, PortTooLarge, Uri, UriErrorKind, UriRef, pct,
  validate,
};

#[test]
fn host_port_rejects_path_query_fragment_delimiters_and_userinfo() {
  for valid in [
    "example.com",
    "example.com:80",
    "example.com:443",
    "example.com:65535",
    "127.0.0.1:8080",
    "[::1]",
    "[::1]:8443",
  ] {
    assert_eq!(validate::host_port(valid), Ok(()), "valid Host {valid:?}");
  }

  for (bad, want_kind, want_at) in [
    // Path delimiters in Host (RFC 9110 §7.2)
    ("example.com/", UriErrorKind::Host, 11),
    ("example.com/path", UriErrorKind::Host, 11),
    ("example.com:80/path", UriErrorKind::Port, 14),
    ("[::1]/path", UriErrorKind::Host, 5),
    ("[::1]:8080/", UriErrorKind::Port, 10),
    // Query delimiters in Host
    ("example.com?q=1", UriErrorKind::Host, 11),
    ("example.com:80?q=1", UriErrorKind::Port, 14),
    ("[::1]?q=1", UriErrorKind::Host, 5),
    ("[::1]:443?q=1", UriErrorKind::Port, 9),
    // Fragment delimiters in Host
    ("example.com#frag", UriErrorKind::Host, 11),
    ("example.com:80#frag", UriErrorKind::Port, 14),
    ("[::1]#frag", UriErrorKind::Host, 5),
    ("[::1]:443#frag", UriErrorKind::Port, 9),
    // Userinfo is forbidden in Host (RFC 9110 §7.2)
    ("user@example.com", UriErrorKind::Host, 4),
    ("user:pass@example.com", UriErrorKind::Port, 5),
    // Empty host, bare port, or non-digit port
    ("", UriErrorKind::Host, 0),
    (":443", UriErrorKind::Host, 0),
    ("example.com:abc", UriErrorKind::Port, 12),
  ] {
    let Err(err) = validate::host_port(bad) else {
      panic!("expected refusal for {bad:?}");
    };
    assert_eq!(err.kind(), want_kind, "kind mismatch for {bad:?}");
    assert_eq!(err.at(), want_at, "offset mismatch for {bad:?}");
  }

  // Port bounds on Authority and Endpoint (valid TCP/UDP range 1..=65535).
  assert_eq!(
    Authority::parse("example.com:0")
      .expect("valid RFC 3986 syntax")
      .port(),
    Ok(Some(0))
  );
  assert_eq!(
    Authority::parse("example.com:65535")
      .expect("valid RFC 3986 syntax")
      .port(),
    Ok(Some(65535))
  );
  assert_eq!(
    Authority::parse("example.com:65536")
      .expect("valid RFC 3986 syntax")
      .port(),
    Err(PortTooLarge)
  );
  assert_eq!(
    Endpoint::parse("http://example.com:0")
      .expect_err("port 0 rejected")
      .kind(),
    EndpointErrorKind::PortOutOfRange
  );
  assert_eq!(
    Endpoint::parse("http://example.com:65536")
      .expect_err("port > 65535 rejected")
      .kind(),
    EndpointErrorKind::PortOutOfRange
  );

  // Origin-form request target refuses authority-form, asterisk-form, and fragments.
  assert_eq!(validate::origin_form("/path?q=1"), Ok(()));
  for (bad, want_kind, want_at) in [
    ("example.com:443", UriErrorKind::Path, 0),
    ("*", UriErrorKind::Path, 0),
    ("/path#frag", UriErrorKind::Path, 5),
    ("/path?q=1#frag", UriErrorKind::Query, 9),
  ] {
    let Err(err) = validate::origin_form(bad) else {
      panic!("expected refusal for {bad:?}");
    };
    assert_eq!(err.kind(), want_kind, "kind mismatch for {bad:?}");
    assert_eq!(err.at(), want_at, "offset mismatch for {bad:?}");
  }
}

#[test]
fn authority_parse_linear_time_on_repeated_at_signs() {
  let n = if cfg!(miri) { 512 } else { 32_768 };

  let many_ats = format!("{}example.com", "@".repeat(n));
  let many_ats_uri = format!("http://{many_ats}/");
  let alternating_ats = format!("{}example.com", "u@".repeat(n));
  let alternating_ref = format!("//{alternating_ats}/p");
  let long_userinfo_two_ats = format!("{}@host@evil.example", "a".repeat(n));
  let bad_userinfo_many_ats = format!("{} {}", "a".repeat(n), "@".repeat(n));
  let bad_userinfo_far_at = format!("{} {}@example.com", "a".repeat(n), "b".repeat(n));
  let valid_colons_userinfo = format!("{}@example.com:8443", "u:".repeat(n / 2));
  let host_port_with_at = format!("{}@example.com", "a".repeat(n));

  let start = Instant::now();

  let err = Authority::parse(&many_ats).expect_err("repeated '@' rejected");
  assert_eq!(err.kind(), UriErrorKind::Host);
  assert_eq!(err.at(), 1);

  let err = Uri::parse(&many_ats_uri).expect_err("repeated '@' in URI rejected");
  assert_eq!(err.kind(), UriErrorKind::Host);
  assert_eq!(err.at(), 8);

  let err = Authority::parse(&alternating_ats).expect_err("alternating '@' rejected");
  assert_eq!(err.kind(), UriErrorKind::Host);
  assert_eq!(err.at(), 3);

  let err = UriRef::parse(&alternating_ref).expect_err("alternating '@' in UriRef rejected");
  assert_eq!(err.kind(), UriErrorKind::Host);
  assert_eq!(err.at(), 5);

  let err = Authority::parse(&long_userinfo_two_ats).expect_err("second '@' after long userinfo");
  assert_eq!(err.kind(), UriErrorKind::Host);
  assert_eq!(err.at(), n + 5);

  let err = Authority::parse(&bad_userinfo_many_ats).expect_err("space before repeated '@'s");
  assert_eq!(err.kind(), UriErrorKind::Userinfo);
  assert_eq!(err.at(), n);

  let err = Authority::parse(&bad_userinfo_far_at).expect_err("space before distant '@'");
  assert_eq!(err.kind(), UriErrorKind::Userinfo);
  assert_eq!(err.at(), n);

  let auth = Authority::parse(&valid_colons_userinfo).expect("long valid userinfo with colons");
  assert_eq!(auth.userinfo().map(str::len), Some(n));
  assert_eq!(auth.host_str(), "example.com");
  assert_eq!(auth.port(), Ok(Some(8443)));

  let err = validate::host_port(&host_port_with_at).expect_err("userinfo rejected in host_port");
  assert_eq!(err.kind(), UriErrorKind::Host);
  assert_eq!(err.at(), n);

  if !cfg!(miri) {
    let elapsed = start.elapsed();
    assert!(
      elapsed < Duration::from_secs(2),
      "authority parsing exceeded linear time bound: {elapsed:?}"
    );
  }
}

#[test]
fn percent_encode_linear_time_single_pass_large_input() {
  let reps = if cfg!(miri) { 64 } else { 4_096 };
  let pattern = b"% /?#\x00\xffA";
  let want_chunk = b"%25%20%2F%3F%23%00%FFA";

  let mut input = Vec::with_capacity(pattern.len() * reps);
  for _ in 0..reps {
    input.extend_from_slice(pattern);
  }
  let expected_len = want_chunk.len() * reps;
  let mut out = vec![0u8; expected_len];
  let mut formatted = String::with_capacity(expected_len);

  let query_pattern = b"a&b=1%20?";
  let query_want_chunk = b"a%26b=1%2520?";
  let mut query_input = Vec::with_capacity(query_pattern.len() * reps);
  for _ in 0..reps {
    query_input.extend_from_slice(query_pattern);
  }
  let query_expected_len = query_want_chunk.len() * reps;
  let mut query_out = vec![0u8; query_expected_len];
  let query_set = pct::EncodeSet::QUERY.remove(b'&');

  let start = Instant::now();

  assert_eq!(
    pct::encoded_len(&input, pct::EncodeSet::UNRESERVED),
    Some(expected_len)
  );
  let written =
    pct::encode_into(&input, pct::EncodeSet::UNRESERVED, &mut out).expect("pre-sized buffer fits");
  assert_eq!(written, expected_len);

  write!(
    &mut formatted,
    "{}",
    pct::encode(&input, pct::EncodeSet::UNRESERVED)
  )
  .expect("String write cannot fail");

  assert_eq!(
    pct::encoded_len(&query_input, query_set),
    Some(query_expected_len)
  );
  let query_written =
    pct::encode_into(&query_input, query_set, &mut query_out).expect("pre-sized query buffer fits");
  assert_eq!(query_written, query_expected_len);

  if !cfg!(miri) {
    let elapsed = start.elapsed();
    assert!(
      elapsed < Duration::from_secs(2),
      "percent-encoding exceeded linear time bound: {elapsed:?}"
    );
  }

  let chunks = out.chunks_exact(want_chunk.len());
  assert!(chunks.remainder().is_empty());
  for chunk in chunks {
    assert_eq!(chunk, want_chunk);
  }
  assert_eq!(formatted.as_bytes(), out.as_slice());

  let query_chunks = query_out.chunks_exact(query_want_chunk.len());
  assert!(query_chunks.remainder().is_empty());
  for chunk in query_chunks {
    assert_eq!(chunk, query_want_chunk);
  }
}

#[test]
fn dot_segment_resolution_linear_time_in_place_backtracking() {
  let n = if cfg!(miri) { 256 } else { 16_384 };

  let base_root_clamp = Uri::parse("https://example.com/a/b/c").expect("valid base");
  let ref_root_clamp_raw = format!("{}target", "../".repeat(n));
  let ref_root_clamp = UriRef::parse(&ref_root_clamp_raw).expect("valid relative ref");

  let base_root = Uri::parse("https://example.com/").expect("valid root base");
  let ref_push_pop_raw = format!("{}{}/final", "/s".repeat(n), "/..".repeat(n));
  let ref_push_pop = UriRef::parse(&ref_push_pop_raw).expect("valid push-pop ref");

  let base_dir = Uri::parse("https://example.com/base/dir/").expect("valid dir base");
  let ref_interleaved_raw = format!("{}end", "seg/../".repeat(n));
  let ref_interleaved = UriRef::parse(&ref_interleaved_raw).expect("valid interleaved ref");

  let deep_base_raw = format!("https://example.com{}/leaf", "/d".repeat(n));
  let deep_base = Uri::parse(&deep_base_raw).expect("valid deep base");
  let half = n / 2;
  let ref_half_up_raw = format!("{}peer", "../".repeat(half));
  let ref_half_up = UriRef::parse(&ref_half_up_raw).expect("valid half-up ref");
  let expected_deep_path = format!("{}/peer", "/d".repeat(n - half));
  let expected_deep_uri = format!("https://example.com{expected_deep_path}");

  let mut buf1 = vec![0u8; base_root_clamp.resolved_max_len(ref_root_clamp)];
  let mut buf2 = vec![0u8; base_root.resolved_max_len(ref_push_pop)];
  let mut buf3 = vec![0u8; base_dir.resolved_max_len(ref_interleaved)];
  let mut buf4 = vec![0u8; deep_base.resolved_max_len(ref_half_up)];

  let start = Instant::now();

  let r1 = base_root_clamp
    .resolve_into(ref_root_clamp, &mut buf1)
    .expect("clamped parent traversal resolves");
  assert_eq!(r1.as_str(), "https://example.com/target");
  assert_eq!(r1.path(), "/target");

  let r2 = base_root
    .resolve_into(ref_push_pop, &mut buf2)
    .expect("deep push then pop resolves");
  assert_eq!(r2.as_str(), "https://example.com/final");
  assert_eq!(r2.path(), "/final");

  let r3 = base_dir
    .resolve_into(ref_interleaved, &mut buf3)
    .expect("interleaved push/pop resolves");
  assert_eq!(r3.as_str(), "https://example.com/base/dir/end");
  assert_eq!(r3.path(), "/base/dir/end");

  let r4 = deep_base
    .resolve_into(ref_half_up, &mut buf4)
    .expect("deep base merge resolves");
  assert_eq!(r4.as_str(), expected_deep_uri);
  assert_eq!(r4.path(), expected_deep_path);

  if !cfg!(miri) {
    let elapsed = start.elapsed();
    assert!(
      elapsed < Duration::from_secs(2),
      "dot-segment resolution exceeded linear time bound: {elapsed:?}"
    );
  }
}

#[test]
fn uri_offsets_exceeding_u16_max_do_not_truncate() {
  let path = format!("/{}", "a".repeat(70_000));
  assert!(path.len() > usize::from(u16::MAX));
  let query = "k=v&tail=12345";
  let frag = "sec";

  let raw_no_frag = format!("https://example.com:8443{path}?{query}");
  let raw = format!("{raw_no_frag}#{frag}");

  let uri = Uri::parse(&raw).expect("long URI parses without offset truncation");
  assert_eq!(uri.scheme(), "https");
  let auth = uri.authority().expect("authority present");
  assert_eq!(auth.host_str(), "example.com");
  assert_eq!(auth.port(), Ok(Some(8443)));
  assert_eq!(uri.path(), path);
  assert_eq!(uri.query(), Some(query));
  assert_eq!(uri.fragment(), Some(frag));

  let stripped = uri.without_fragment();
  assert_eq!(stripped.as_str(), raw_no_frag);
  assert_eq!(stripped.path(), path);
  assert_eq!(stripped.query(), Some(query));
  assert_eq!(stripped.fragment(), None);

  let uri_ref = UriRef::parse(&raw).expect("long UriRef parses");
  assert!(!uri_ref.is_relative());
  assert_eq!(uri_ref.scheme(), Some("https"));
  assert_eq!(uri_ref.path(), path);
  assert_eq!(uri_ref.query(), Some(query));
  assert_eq!(uri_ref.fragment(), Some(frag));

  let endpoint = Endpoint::parse(&raw_no_frag).expect("long Endpoint parses");
  assert_eq!(endpoint.path(), path);
  assert_eq!(endpoint.query(), Some(query));
  assert_eq!(endpoint.path_and_query(), format!("{path}?{query}"));

  // Query itself also exceeds u16::MAX so total length crosses 2 * 65_536.
  let big_query = format!("q={}", "b".repeat(70_000));
  let raw_huge = format!("https://example.com{path}?{big_query}#end");
  assert!(raw_huge.len() > usize::from(u16::MAX) * 2);
  let huge_uri = Uri::parse(&raw_huge).expect("140 KiB URI parses cleanly");
  assert_eq!(huge_uri.path(), path);
  assert_eq!(huge_uri.query(), Some(big_query.as_str()));
  assert_eq!(huge_uri.fragment(), Some("end"));

  // origin_form validator accepts > 64 KiB targets and reports exact usize error offsets.
  let ok_target = format!("{path}?{query}");
  assert_eq!(validate::origin_form(&ok_target), Ok(()));

  let bad_query_target = format!("{path}?bad#frag");
  let err = validate::origin_form(&bad_query_target).expect_err("fragment rejected in origin-form");
  assert_eq!(err.kind(), UriErrorKind::Query);
  assert_eq!(err.at(), path.len() + 4);
  assert!(err.at() > usize::from(u16::MAX));

  let bad_path_target = format!("{path} ");
  let err = validate::origin_form(&bad_path_target).expect_err("space rejected in origin-form");
  assert_eq!(err.kind(), UriErrorKind::Path);
  assert_eq!(err.at(), path.len());
  assert!(err.at() > usize::from(u16::MAX));
}

#[test]
fn authority_form_hostname_over_64_bytes_parses_cleanly() {
  let cases = [
    (
      format!("{}.{}.example.com", "a".repeat(40), "b".repeat(30)),
      "443",
      443u16,
    ),
    ("sub-host-0123456789".repeat(7), "8443", 8443u16),
    (
      format!(
        "{}.{}.{}.{}.com",
        "a".repeat(60),
        "b".repeat(60),
        "c".repeat(60),
        "d".repeat(60)
      ),
      "443",
      443u16,
    ),
    (
      format!("{}_node.example.com", "h".repeat(70)),
      "8080",
      8080u16,
    ),
  ];

  for (host, port_str, port_num) in cases {
    assert!(host.len() > 64, "test vector must exceed 64 bytes: {host}");
    let target = format!("{host}:{port_str}");

    let auth = Authority::parse(&target).expect("long scheme-less authority must parse");
    assert_eq!(auth.userinfo(), None);
    assert_eq!(auth.host_str(), host);
    assert!(matches!(auth.host(), Host::RegName(h) if h == host));
    assert_eq!(auth.port_str(), Some(port_str));
    assert_eq!(auth.port(), Ok(Some(port_num)));

    assert_eq!(validate::host_port(&target), Ok(()));
  }

  // Generic URI parsing imposes no artificial 64-byte scheme length cap either.
  let long_scheme = "a".repeat(80);
  let raw = format!("{long_scheme}:443");
  let uri = Uri::parse(&raw).expect("scheme longer than 64 bytes parses");
  assert_eq!(uri.scheme(), long_scheme);
  assert_eq!(uri.path(), "443");
}
