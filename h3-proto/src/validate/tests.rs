use super::*;
use crate::{
  Headers,
  qpack::{decode_field_section_into, encode_field_section_from},
};

/// QPACK-encodes `pairs` into a fresh section buffer (static-only encoder; literal
/// names emitted verbatim, so uppercase names survive for the validator to reject).
fn section(pairs: &[(&str, &str)]) -> std::vec::Vec<u8> {
  let mut buf = std::vec![0u8; 4096];
  let (n, _) = encode_field_section_from(pairs, buf.as_mut_slice(), None).expect("encode");
  buf.truncate(n);
  buf
}

/// Runs outbound request validation the same way production `OutboundValidator`
/// does: `OutboundScan::finish` followed by `verify_outbound_authority_host`
/// when `needs_authority_host_match` asks for it.
fn finish_outbound_request<H: Headers + ?Sized>(
  out: &OutboundScan,
  headers: &H,
) -> Result<(), H3Error> {
  out.finish(MessageKind::Request)?;
  if out.needs_authority_host_match(MessageKind::Request) {
    verify_outbound_authority_host(headers).map_err(|e| match e {
      crate::Error::Protocol(h3) => h3,
      other => panic!("unexpected outbound error: {other:?}"),
    })?;
  }
  Ok(())
}

/// Encodes, decodes, then validates `pairs` under `kind`.
fn check(kind: MessageKind, pairs: &[(&str, &str)]) -> Result<(), H3Error> {
  let bytes = section(pairs);
  let mut scratch = std::vec![0u8; 4096];
  let mut hs = decode_field_section_into(&bytes, scratch.as_mut_slice()).expect("decode");
  validate(kind, &mut hs)
}

// ── requests ────────────────────────────────────────────────────────────────

#[test]
fn valid_get_request_ok() {
  assert!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "x")
      ]
    )
    .is_ok()
  );
}

#[test]
fn non_http_scheme_without_authority_ok() {
  // Non-http(s) schemes keep optional :authority (RFC 9114 §4.3.1).
  for scheme in ["urn", "mailto"] {
    let pairs = [(":method", "GET"), (":scheme", scheme), (":path", "/")];
    assert!(check(MessageKind::Request, &pairs).is_ok());
    let mut out = OutboundScan::new();
    for &(k, v) in &pairs {
      out.observe(k, v.as_bytes());
    }
    assert!(out.finish(MessageKind::Request).is_ok());
  }
}

#[test]
fn http_and_https_authority_and_host_rules() {
  let check_both = |pairs: &[(&str, &str)]| -> (Result<(), H3Error>, Result<(), H3Error>) {
    let inbound = check(MessageKind::Request, pairs);
    let mut out = OutboundScan::new();
    for &(k, v) in pairs {
      out.observe(k, v.as_bytes());
    }
    let outbound = finish_outbound_request(&out, pairs);
    (inbound, outbound)
  };

  let bad_cases: &[(&str, &[(&str, &str)])] = &[
    (
      "https neither :authority nor host",
      &[(":method", "GET"), (":scheme", "https"), (":path", "/")],
    ),
    (
      "http neither :authority nor host",
      &[(":method", "GET"), (":scheme", "http"), (":path", "/")],
    ),
    (
      "uppercase HTTPS neither :authority nor host",
      &[(":method", "GET"), (":scheme", "HTTPS"), (":path", "/")],
    ),
    (
      "uppercase HTTP neither :authority nor host",
      &[(":method", "GET"), (":scheme", "HTTP"), (":path", "/")],
    ),
    (
      "empty :authority alone",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", ""),
        (":path", "/"),
      ],
    ),
    (
      "empty :authority with non-empty host",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", ""),
        (":path", "/"),
        ("host", "example.com"),
      ],
    ),
    (
      "empty host alone",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", ""),
      ],
    ),
    (
      "empty host with non-empty :authority",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        ("host", ""),
      ],
    ),
    (
      "mismatched :authority and host",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "a.example"),
        (":path", "/"),
        ("host", "b.example"),
      ],
    ),
    (
      "duplicate host headers",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", "a.example"),
        ("host", "a.example"),
      ],
    ),
  ];
  for &(label, pairs) in bad_cases {
    assert_eq!(
      check_both(pairs),
      (Err(H3Error::MessageError), Err(H3Error::MessageError)),
      "{label} must fail with H3_MESSAGE_ERROR on both inbound and outbound"
    );
  }

  let good_cases: &[(&str, &[(&str, &str)])] = &[
    (
      "host alone on https",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", "example.com"),
      ],
    ),
    (
      "host alone on http",
      &[
        (":method", "GET"),
        (":scheme", "http"),
        (":path", "/"),
        ("host", "example.com:8080"),
      ],
    ),
    (
      "both :authority and host alike",
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        ("host", "example.com"),
      ],
    ),
    (
      "uppercase HTTPS with :authority",
      &[
        (":method", "GET"),
        (":scheme", "HTTPS"),
        (":authority", "example.com"),
        (":path", "/"),
      ],
    ),
    (
      "uppercase HTTPS with host alone",
      &[
        (":method", "GET"),
        (":scheme", "HTTPS"),
        (":path", "/"),
        ("host", "example.com"),
      ],
    ),
  ];
  for &(label, pairs) in good_cases {
    assert_eq!(
      check_both(pairs),
      (Ok(()), Ok(())),
      "{label} must succeed on both inbound and outbound"
    );
  }
}

#[test]
fn request_missing_method_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[(":scheme", "https"), (":path", "/")]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn request_missing_scheme_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[(":method", "GET"), (":path", "/"), (":authority", "x")]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn request_missing_path_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn request_with_status_is_error() {
  // A response pseudo-header must not appear in a request.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        (":status", "200")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn request_with_unknown_pseudo_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        (":bogus", "x")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn normal_method_with_protocol_is_error() {
  // :protocol is only valid with CONNECT (Extended CONNECT).
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        (":protocol", "websocket")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn connect_with_scheme_is_error() {
  // Plain CONNECT must NOT carry :scheme / :path.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":authority", "x"),
        (":scheme", "https")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn connect_with_path_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[(":method", "CONNECT"), (":authority", "x"), (":path", "/")]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn connect_missing_authority_is_error() {
  assert_eq!(
    check(MessageKind::Request, &[(":method", "CONNECT")]).unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn plain_connect_ok() {
  assert!(
    check(
      MessageKind::Request,
      &[(":method", "CONNECT"), (":authority", "example.com:443")]
    )
    .is_ok()
  );
}

#[test]
fn extended_connect_requires_protocol_and_scheme_path() {
  assert!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/"),
        (":authority", "x")
      ]
    )
    .is_ok()
  );
}

#[test]
fn extended_connect_missing_scheme_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":path", "/"),
        (":authority", "x")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

/// The WS tunnel's exact Extended-CONNECT handshake (mirrors `connection::tests`
/// `CONNECT_REQUEST` / `tiers::REQUEST_HEADERS`) must validate clean, or the
/// tunnel suite regresses.
#[test]
fn tunnel_extended_connect_handshake_ok() {
  assert!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "example.com")
      ]
    )
    .is_ok()
  );
}

#[test]
fn pseudo_after_regular_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        ("x-foo", "bar"),
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn duplicate_method_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":method", "POST"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn request_with_regular_field_ok() {
  // A normal lowercase regular field after the pseudo-headers is fine.
  assert!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        ("user-agent", "x")
      ]
    )
    .is_ok()
  );
}

// ── field rules (§4.2) ────────────────────────────────────────────────────────

#[test]
fn connection_specific_field_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        ("connection", "keep-alive")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn transfer_encoding_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        ("transfer-encoding", "chunked")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn te_must_be_trailers() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        ("te", "gzip")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
  assert!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        ("te", "trailers")
      ]
    )
    .is_ok()
  );
}

#[test]
fn uppercase_field_name_is_error() {
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        ("X-Foo", "bar")
      ]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

// ── responses ─────────────────────────────────────────────────────────────────

#[test]
fn response_requires_status() {
  assert_eq!(
    check(MessageKind::Response, &[("content-type", "text/plain")]).unwrap_err(),
    H3Error::MessageError
  );
  assert!(check(MessageKind::Response, &[(":status", "200")]).is_ok());
}

#[test]
fn response_with_regular_field_ok() {
  assert!(
    check(
      MessageKind::Response,
      &[(":status", "200"), ("sec-websocket-accept", "abc")]
    )
    .is_ok()
  );
}

#[test]
fn response_with_request_pseudo_is_error() {
  assert_eq!(
    check(
      MessageKind::Response,
      &[(":status", "200"), (":method", "GET")]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn duplicate_status_is_error() {
  assert_eq!(
    check(
      MessageKind::Response,
      &[(":status", "200"), (":status", "201")]
    )
    .unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn final_response_with_interim_status_is_error() {
  // A 1xx status in a final-response context is rejected.
  assert_eq!(
    check(MessageKind::Response, &[(":status", "100")]).unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn interim_response_ok() {
  assert!(check(MessageKind::Interim, &[(":status", "103")]).is_ok());
}

#[test]
fn interim_response_with_final_status_is_error() {
  assert_eq!(
    check(MessageKind::Interim, &[(":status", "200")]).unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn response_with_out_of_range_status_is_error() {
  assert_eq!(
    check(MessageKind::Response, &[(":status", "99")]).unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn response_with_non_numeric_status_is_error() {
  assert_eq!(
    check(MessageKind::Response, &[(":status", "ok")]).unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn strict_status_rejects_non_3xx_digit_shapes() {
  // A valid `:status` is EXACTLY three ASCII digits in `100..=599`. Everything
  // else is `MessageError`, regardless of the response context (final or interim).
  // - `999`: three digits but out of class (`> 599`).
  // - `1000`: four digits — too long, even though it parses as an integer.
  // - `0200`: a leading-zero four-char form that an integer parse would read as
  //   `200`; the three-digit shape check rejects it BEFORE any range test.
  // - `099`: three digits but `< 100` (interim class starts at `100`).
  // - `2xx`: a non-digit byte in a three-char value.
  for bad in ["999", "1000", "0200", "099", "2xx"] {
    assert_eq!(
      check(MessageKind::Response, &[(":status", bad)]).unwrap_err(),
      H3Error::MessageError,
      "final-context `:status` {bad:?} must be rejected"
    );
    assert_eq!(
      check(MessageKind::Interim, &[(":status", bad)]).unwrap_err(),
      H3Error::MessageError,
      "interim-context `:status` {bad:?} must be rejected"
    );
  }
}

#[test]
fn strict_status_accepts_exactly_3_digit_in_class() {
  // The boundary values of each class: `100`/`103` interim, `200`/`599` final.
  assert!(
    check(MessageKind::Interim, &[(":status", "100")]).is_ok(),
    "100 is the first interim status"
  );
  assert!(
    check(MessageKind::Interim, &[(":status", "103")]).is_ok(),
    "103 is a valid interim status"
  );
  assert!(
    check(MessageKind::Response, &[(":status", "200")]).is_ok(),
    "200 is the first final status"
  );
  assert!(
    check(MessageKind::Response, &[(":status", "599")]).is_ok(),
    "599 is the last in-class final status"
  );
}

#[test]
fn status_is_2xx_accepts_only_3_digit_2xx() {
  // The CONNECT-acceptance classifier: exactly three ASCII digits, leading `2`.
  for ok in ["200", "201", "204", "299"] {
    assert!(status_is_2xx(ok), "{ok} is a 2xx success code");
  }
  // Interim, other final classes, and every malformed shape are NOT 2xx.
  for bad in [
    "100", "103", // interim
    "300", "404", "500", "599", // non-2xx final
    "2", "20", "2000", // wrong length
    "02x", "2x0", "0200", "099", // non-digit / leading zero
    "",    // empty
  ] {
    assert!(!status_is_2xx(bad), "{bad:?} must not classify as 2xx");
  }
}

// ── trailers ──────────────────────────────────────────────────────────────────

#[test]
fn trailers_reject_pseudo_headers() {
  assert_eq!(
    check(MessageKind::Trailers, &[(":status", "200")]).unwrap_err(),
    H3Error::MessageError
  );
  assert!(check(MessageKind::Trailers, &[("x-checksum", "abc")]).is_ok());
}

#[test]
fn trailers_reject_connection_specific() {
  assert_eq!(
    check(MessageKind::Trailers, &[("connection", "close")]).unwrap_err(),
    H3Error::MessageError
  );
}

#[test]
fn empty_trailers_ok() {
  assert!(check(MessageKind::Trailers, &[]).is_ok());
}

// ── response_is_interim ───────────────────────────────────────────────────────

#[test]
fn interim_status_detection() {
  let bytes = section(&[(":status", "103")]);
  let mut scratch = std::vec![0u8; 4096];
  let mut hs = decode_field_section_into(&bytes, scratch.as_mut_slice()).unwrap();
  assert_eq!(response_is_interim(&mut hs).unwrap(), Some(true));
}

#[test]
fn final_status_is_not_interim() {
  let bytes = section(&[(":status", "200")]);
  let mut scratch = std::vec![0u8; 4096];
  let mut hs = decode_field_section_into(&bytes, scratch.as_mut_slice()).unwrap();
  assert_eq!(response_is_interim(&mut hs).unwrap(), Some(false));
}

#[test]
fn no_status_is_none() {
  let bytes = section(&[("content-type", "text/plain")]);
  let mut scratch = std::vec![0u8; 4096];
  let mut hs = decode_field_section_into(&bytes, scratch.as_mut_slice()).unwrap();
  assert_eq!(response_is_interim(&mut hs).unwrap(), None);
}

// ── invariant exclusions (RFC 9114 §4.2 / §4.3 / RFC 8441 / RFC 9220) ────────

#[test]
fn te_trailers_exclusion_and_all_forbidden_connection_fields_across_kinds() {
  // Exclusion: `te: trailers` is the sole permitted `te` value across every message kind.
  assert!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "x"),
        (":path", "/"),
        ("te", "trailers"),
      ]
    )
    .is_ok()
  );
  assert!(
    check(
      MessageKind::Response,
      &[(":status", "200"), ("te", "trailers")]
    )
    .is_ok()
  );
  assert!(
    check(
      MessageKind::Interim,
      &[(":status", "103"), ("te", "trailers")]
    )
    .is_ok()
  );
  assert!(check(MessageKind::Trailers, &[("te", "trailers")]).is_ok());

  // Boundaries of the `te: trailers` exclusion: wrong case or extra tokens are rejected.
  for &(name, value) in &[
    ("te", "Trailers"),
    ("TE", "trailers"),
    ("te", "trailers, gzip"),
    ("te", ""),
  ] {
    assert_eq!(
      check(
        MessageKind::Request,
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "x"),
          (":path", "/"),
          (name, value),
        ]
      ),
      Err(H3Error::MessageError),
      "({name:?}, {value:?}) must not pass the te=trailers exclusion"
    );
  }

  // All five forbidden connection-specific fields are rejected across Request, Response, Trailers.
  for forbidden in [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
  ] {
    assert_eq!(
      check(
        MessageKind::Request,
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "x"),
          (":path", "/"),
          (forbidden, "x"),
        ]
      ),
      Err(H3Error::MessageError),
      "request must reject {forbidden}"
    );
    assert_eq!(
      check(
        MessageKind::Response,
        &[(":status", "200"), (forbidden, "x")]
      ),
      Err(H3Error::MessageError),
      "response must reject {forbidden}"
    );
    assert_eq!(
      check(MessageKind::Trailers, &[(forbidden, "x")]),
      Err(H3Error::MessageError),
      "trailers must reject {forbidden}"
    );
  }
}

#[test]
fn extended_connect_missing_path_and_authority_are_errors() {
  // Extended CONNECT (`:method=CONNECT` + `:protocol`) is excluded from plain CONNECT's
  // no-scheme/no-path rule and requires `:scheme`, `:path`, and `:authority`.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":authority", "example.com"),
      ]
    ),
    Err(H3Error::MessageError),
    "extended CONNECT missing :path must fail"
  );
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
      ]
    ),
    Err(H3Error::MessageError),
    "extended CONNECT missing :authority must fail"
  );
}

#[test]
fn outbound_scan_matches_inbound_exclusions() {
  let run_outbound = |kind: MessageKind, pairs: &[(&str, &str)]| {
    let mut scan = OutboundScan::new();
    for &(k, v) in pairs {
      scan.observe(k, v.as_bytes());
    }
    scan.finish(kind)
  };

  // Accepted exclusions: te=trailers, non-http scheme without :authority, plain CONNECT,
  // Extended CONNECT, empty trailers.
  assert!(
    run_outbound(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        ("te", "trailers"),
      ]
    )
    .is_ok()
  );
  assert!(
    run_outbound(
      MessageKind::Request,
      &[(":method", "GET"), (":scheme", "urn"), (":path", "/")]
    )
    .is_ok()
  );
  assert!(
    run_outbound(
      MessageKind::Request,
      &[(":method", "CONNECT"), (":authority", "example.com:443")]
    )
    .is_ok()
  );
  assert!(
    run_outbound(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "example.com"),
      ]
    )
    .is_ok()
  );
  assert!(run_outbound(MessageKind::Trailers, &[]).is_ok());

  // Rejected cases on the same OutboundScan path.
  for forbidden in ["keep-alive", "proxy-connection", "upgrade"] {
    assert_eq!(
      run_outbound(
        MessageKind::Response,
        &[(":status", "200"), (forbidden, "x")]
      ),
      Err(H3Error::MessageError),
      "outbound response must reject {forbidden}"
    );
  }
  assert_eq!(
    run_outbound(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        ("te", "gzip"),
      ]
    ),
    Err(H3Error::MessageError)
  );
  assert_eq!(
    run_outbound(
      MessageKind::Request,
      &[
        ("x-first", "1"),
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
      ]
    ),
    Err(H3Error::MessageError)
  );
}

#[test]
fn response_is_interim_connection_early_return_and_local_err_drain_exclusions() {
  let mut scratch = [0u8; 64];

  // Exclusion 1: when no local error preceded `:status`, `response_is_interim_connection`
  // returns early on `:status` without draining later lines (leaving full decode to validate).
  // Wire: prefix [0x00, 0x00], `:status: 103` (static #24 -> 0xd8), trailing dynamic ref 0x80.
  let early = [0x00, 0x00, 0xd8, 0x80];
  let mut hs = decode_field_section_into(&early, &mut scratch).unwrap();
  assert_eq!(response_is_interim_connection(&mut hs), Ok(Some(true)));

  // Exclusion 2: once a non-wire error (non-UTF-8 field name -> InvalidString ->
  // MessageError, or small scratch -> Buffer -> ExcessiveLoad) occurred BEFORE
  // `:status`, the scan does NOT early-return at `:status`; with clean trailing
  // lines it returns that stream error, and with a trailing wire QPACK error it
  // continues draining so `QpackDecompressionFailed` wins.
  let bad_name_then_status = [0x00, 0x00, 0x21, 0xff, 0x01, b'1', 0xd9];
  let mut hs = decode_field_section_into(&bad_name_then_status, &mut scratch).unwrap();
  assert_eq!(
    response_is_interim_connection(&mut hs),
    Err(H3Error::MessageError)
  );

  let bad_name_then_status_then_wire = [0x00, 0x00, 0x21, 0xff, 0x01, b'1', 0xd9, 0x80];
  let mut hs = decode_field_section_into(&bad_name_then_status_then_wire, &mut scratch).unwrap();
  assert_eq!(
    response_is_interim_connection(&mut hs),
    Err(H3Error::QpackDecompressionFailed)
  );

  // Obs-text field value (`0x80..=0xFF`) BEFORE `:status` does not fail the
  // interim sniff, and after `:status` validates cleanly as a response.
  let obs_val_then_status = [0x00, 0x00, 0x21, b'x', 0x02, 0x80, 0xff, 0xd9];
  let mut hs = decode_field_section_into(&obs_val_then_status, &mut scratch).unwrap();
  assert_eq!(response_is_interim_connection(&mut hs), Ok(Some(false)));
  let status_then_obs_val = [0x00, 0x00, 0xd9, 0x21, b'x', 0x02, 0x80, 0xff];
  let mut hs2 = decode_field_section_into(&status_then_obs_val, &mut scratch).unwrap();
  assert_eq!(validate(MessageKind::Response, &mut hs2), Ok(()));
}

/// Encodes a string of ASCII `'0'` (5-bit code `00000`) and `'1'` (5-bit code
/// `00001`) using canonical RFC 7541 Appendix B Huffman codes.
fn huff_encode_01(raw: &[u8]) -> std::vec::Vec<u8> {
  let mut out = std::vec::Vec::new();
  let mut acc: u32 = 0;
  let mut nbits: u32 = 0;
  for &b in raw {
    let code = match b {
      b'0' => 0u32,
      b'1' => 1u32,
      other => panic!("unsupported byte for 0/1 Huffman helper: {other}"),
    };
    acc = (acc << 5) | code;
    nbits += 5;
    while nbits >= 8 {
      nbits -= 8;
      out.push(((acc >> nbits) & 0xff) as u8);
      acc &= (1u32 << nbits) - 1;
    }
  }
  if nbits > 0 {
    let pad = 8 - nbits;
    out.push((((acc << pad) | ((1u32 << pad) - 1)) & 0xff) as u8);
  }
  out
}

/// Appends a QPACK literal field line with static name reference and a
/// Huffman-coded value (RFC 9204 §4.5.4).
fn push_huff_static_name_line(out: &mut std::vec::Vec<u8>, name_idx: u8, raw_value: &[u8]) {
  // 0 1 N=0 T=1 name_idx(4+): static `:authority` = 0, `host` is literal name.
  if name_idx < 15 {
    out.push(0x50 | name_idx);
  } else {
    out.push(0x5f);
    let mut rem = usize::from(name_idx - 15);
    while rem >= 128 {
      out.push(((rem & 0x7f) as u8) | 0x80);
      rem >>= 7;
    }
    out.push(rem as u8);
  }
  let enc = huff_encode_01(raw_value);
  // Value string: H=1 + 7-bit prefix length.
  if enc.len() < 127 {
    out.push(0x80 | (enc.len() as u8));
  } else {
    out.push(0xff);
    let mut rem = enc.len() - 127;
    while rem >= 128 {
      out.push(((rem & 0x7f) as u8) | 0x80);
      rem >>= 7;
    }
    out.push(rem as u8);
  }
  out.extend_from_slice(&enc);
}

/// Builds a QPACK request section where `:authority` and `host` are both
/// Huffman-encoded, exercising streaming `ValueRef::Huffman` comparison when
/// later lines overwrite the streaming scratch buffer.
fn huffman_request_section(auth: &str, host: &str) -> std::vec::Vec<u8> {
  // Prefix [0x00, 0x00], `:method: GET` (static 17 -> 0xd1),
  // `:scheme: https` (static 23 -> 0xd7), `:path: /` (static 1 -> 0xc1).
  let mut wire = std::vec![0x00, 0x00, 0xd1, 0xd7, 0xc1];
  // Static index 0 is `:authority`.
  push_huff_static_name_line(&mut wire, 0, auth.as_bytes());
  // Literal name `host` (0 0 1 N=0 H=0 len=4 -> 0x24) + Huffman value.
  wire.push(0x24);
  wire.extend_from_slice(b"host");
  let enc = huff_encode_01(host.as_bytes());
  if enc.len() < 127 {
    wire.push(0x80 | (enc.len() as u8));
  } else {
    wire.push(0xff);
    let mut rem = enc.len() - 127;
    while rem >= 128 {
      wire.push(((rem & 0x7f) as u8) | 0x80);
      rem >>= 7;
    }
    wire.push(rem as u8);
  }
  wire.extend_from_slice(&enc);
  wire
}

struct CountingHeaders<'a> {
  pairs: &'a [(&'a str, &'a str)],
  passes: core::cell::Cell<usize>,
}

impl crate::Headers for CountingHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(crate::HeaderField<'_>)) -> Result<(), crate::Error> {
    self.passes.set(self.passes.get() + 1);
    self.pairs.for_each(f)
  }
}

#[test]
fn authority_host_octet_comparison_boundaries_both_directions() {
  let check_outbound = |pairs: &[(&str, &str)]| -> (Result<(), H3Error>, usize) {
    let counting = CountingHeaders {
      pairs,
      passes: core::cell::Cell::new(0),
    };
    let mut out = OutboundScan::new();
    counting
      .for_each(&mut |field| out.observe(field.name(), field.value()))
      .unwrap();
    let res = finish_outbound_request(&out, &counting);
    (res, counting.passes.get())
  };

  let check_huffman_inbound = |auth: &str, host: &str| -> Result<(), H3Error> {
    let wire = huffman_request_section(auth, host);
    let mut scratch = std::vec![0u8; 4096];
    let mut hs = decode_field_section_into(&wire, scratch.as_mut_slice()).expect("decode");
    validate(MessageKind::Request, &mut hs)
  };

  // Without a `host` header, outbound validation never takes a second pass.
  let no_host = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "example.com"),
    (":path", "/"),
  ];
  assert_eq!(check_outbound(&no_host), (Ok(()), 1));

  for len in [63usize, 64, 65, 200] {
    let equal = "0".repeat(len);
    let mut diff_last = "0".repeat(len - 1);
    diff_last.push('1');

    // Equal at 63, 64, 65, and 200 octets: accepted in both directions (raw, Huffman, outbound).
    let eq_pairs = [
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", equal.as_str()),
      (":path", "/"),
      ("host", equal.as_str()),
    ];
    assert_eq!(
      check(MessageKind::Request, &eq_pairs),
      Ok(()),
      "inbound raw equal len={len} must succeed"
    );
    assert_eq!(
      check_huffman_inbound(&equal, &equal),
      Ok(()),
      "inbound Huffman equal len={len} must succeed"
    );
    let (out_res, passes) = check_outbound(&eq_pairs);
    assert_eq!(out_res, Ok(()), "outbound equal len={len} must succeed");
    let expected_passes = 1 + len.div_ceil(OUTBOUND_AUTHORITY_WINDOW);
    assert_eq!(
      passes, expected_passes,
      "outbound pass count at len={len} should be 1 + ceil(len/64)"
    );

    // Same length, differing only in the last octet: rejected in both directions.
    let diff_pairs = [
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", equal.as_str()),
      (":path", "/"),
      ("host", diff_last.as_str()),
    ];
    assert_eq!(
      check(MessageKind::Request, &diff_pairs),
      Err(H3Error::MessageError),
      "inbound raw last-octet mismatch len={len} must fail"
    );
    assert_eq!(
      check_huffman_inbound(&equal, &diff_last),
      Err(H3Error::MessageError),
      "inbound Huffman last-octet mismatch len={len} must fail"
    );
    assert_eq!(
      check_outbound(&diff_pairs).0,
      Err(H3Error::MessageError),
      "outbound last-octet mismatch len={len} must fail"
    );

    // One a prefix of the other (both directions of containment) at every boundary.
    let shorter = "0".repeat(len - 1);
    for (label, auth, host) in [
      ("authority prefix of host", shorter.as_str(), equal.as_str()),
      ("host prefix of authority", equal.as_str(), shorter.as_str()),
    ] {
      let prefix_pairs = [
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", auth),
        (":path", "/"),
        ("host", host),
      ];
      assert_eq!(
        check(MessageKind::Request, &prefix_pairs),
        Err(H3Error::MessageError),
        "inbound raw {label} (len={len}) must fail"
      );
      assert_eq!(
        check_huffman_inbound(auth, host),
        Err(H3Error::MessageError),
        "inbound Huffman {label} (len={len}) must fail"
      );
      let (out_res, passes) = check_outbound(&prefix_pairs);
      assert_eq!(
        out_res,
        Err(H3Error::MessageError),
        "outbound {label} (len={len}) must fail"
      );
      assert_eq!(
        passes, 2,
        "outbound length mismatch ({label}, len={len}) must reject on pass 0"
      );
    }
  }
}

#[test]
fn authority_host_264_and_265_octet_boundary() {
  let check_outbound = |pairs: &[(&str, &str)]| -> (Result<(), H3Error>, usize) {
    let counting = CountingHeaders {
      pairs,
      passes: core::cell::Cell::new(0),
    };
    let mut out = OutboundScan::new();
    counting
      .for_each(&mut |field| out.observe(field.name(), field.value()))
      .unwrap();
    let res = finish_outbound_request(&out, &counting);
    (res, counting.passes.get())
  };

  let check_huffman_inbound = |auth: &str, host: &str| -> Result<(), H3Error> {
    let wire = huffman_request_section(auth, host);
    let mut scratch = std::vec![0u8; 4096];
    let mut hs = decode_field_section_into(&wire, scratch.as_mut_slice()).expect("decode");
    validate(MessageKind::Request, &mut hs)
  };

  // 264 octets: exact stack buffer limit — equal accepted, last-octet diff rejected.
  let eq_264 = "0".repeat(264);
  let mut diff_264 = "0".repeat(263);
  diff_264.push('1');
  let eq_264_pairs = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", eq_264.as_str()),
    (":path", "/"),
    ("host", eq_264.as_str()),
  ];
  assert_eq!(check(MessageKind::Request, &eq_264_pairs), Ok(()));
  assert_eq!(check_huffman_inbound(&eq_264, &eq_264), Ok(()));
  assert_eq!(check_outbound(&eq_264_pairs).0, Ok(()));

  let diff_264_pairs = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", eq_264.as_str()),
    (":path", "/"),
    ("host", diff_264.as_str()),
  ];
  assert_eq!(
    check(MessageKind::Request, &diff_264_pairs),
    Err(H3Error::MessageError)
  );
  assert_eq!(
    check_huffman_inbound(&eq_264, &diff_264),
    Err(H3Error::MessageError)
  );
  assert_eq!(
    check_outbound(&diff_264_pairs).0,
    Err(H3Error::MessageError)
  );

  // 265 octets with an equal `host`: decoded section refuses with H3_MESSAGE_ERROR,
  // while outbound window comparison still accepts equal octets.
  let eq_265 = "0".repeat(265);
  let eq_265_pairs = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", eq_265.as_str()),
    (":path", "/"),
    ("host", eq_265.as_str()),
  ];
  assert_eq!(
    check(MessageKind::Request, &eq_265_pairs),
    Err(H3Error::MessageError)
  );
  assert_eq!(
    check_huffman_inbound(&eq_265, &eq_265),
    Err(H3Error::MessageError)
  );
  assert_eq!(check_outbound(&eq_265_pairs).0, Ok(()));

  // 265 octets without `host`: accepted in both directions (and single-pass outbound).
  let no_host_265 = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", eq_265.as_str()),
    (":path", "/"),
  ];
  assert_eq!(check(MessageKind::Request, &no_host_265), Ok(()));
  assert_eq!(check_outbound(&no_host_265), (Ok(()), 1));
}

#[test]
fn extended_connect_authority_and_host_rules() {
  let check_both = |pairs: &[(&str, &str)]| -> (Result<(), H3Error>, Result<(), H3Error>) {
    let inbound = check(MessageKind::Request, pairs);
    let mut out = OutboundScan::new();
    for &(k, v) in pairs {
      out.observe(k, v.as_bytes());
    }
    let outbound = finish_outbound_request(&out, pairs);
    (inbound, outbound)
  };

  let auth_264 = "a".repeat(264);
  let auth_265 = "a".repeat(265);

  let good_cases: &[(&str, &[(&str, &str)])] = &[
    (
      "websocket https with equal host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "example.com"),
        ("host", "example.com"),
      ],
    ),
    (
      "websocket http with equal host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "http"),
        (":path", "/chat"),
        (":authority", "example.com:8080"),
        ("host", "example.com:8080"),
      ],
    ),
    (
      "connect-udp https with equal host",
      &[
        (":method", "CONNECT"),
        (":protocol", "connect-udp"),
        (":scheme", "https"),
        (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
        (":authority", "proxy.example"),
        ("host", "proxy.example"),
      ],
    ),
    (
      "websocket https with 264-octet equal host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", auth_264.as_str()),
        ("host", auth_264.as_str()),
      ],
    ),
    (
      "websocket https with 265-octet authority and no host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", auth_265.as_str()),
      ],
    ),
    (
      "plain CONNECT unchanged",
      &[
        (":method", "CONNECT"),
        (":authority", "example.com:443"),
        ("host", "other.example:443"),
      ],
    ),
  ];
  for &(label, pairs) in good_cases {
    assert_eq!(
      check_both(pairs),
      (Ok(()), Ok(())),
      "{label} must succeed on both inbound and outbound"
    );
  }

  let bad_cases: &[(&str, &[(&str, &str)])] = &[
    (
      "websocket https with different host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "a.example"),
        ("host", "b.example"),
      ],
    ),
    (
      "websocket HTTP uppercase with different host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "HTTP"),
        (":path", "/chat"),
        (":authority", "a.example"),
        ("host", "b.example"),
      ],
    ),
    (
      "connect-udp https with different host",
      &[
        (":method", "CONNECT"),
        (":protocol", "connect-udp"),
        (":scheme", "https"),
        (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
        (":authority", "a.example"),
        ("host", "b.example"),
      ],
    ),
    (
      "websocket https with empty host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "example.com"),
        ("host", ""),
      ],
    ),
    (
      "websocket https with duplicate host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "example.com"),
        ("host", "example.com"),
        ("host", "example.com"),
      ],
    ),
    (
      "websocket https with empty authority",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", ""),
      ],
    ),
    (
      "websocket https with empty authority and non-empty host",
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", ""),
        ("host", "example.com"),
      ],
    ),
  ];
  for &(label, pairs) in bad_cases {
    assert_eq!(
      check_both(pairs),
      (Err(H3Error::MessageError), Err(H3Error::MessageError)),
      "{label} must fail with H3_MESSAGE_ERROR on both inbound and outbound"
    );
  }

  // Extended CONNECT with 265-octet `:authority` and equal `host`: inbound refuses,
  // outbound window comparison accepts.
  let ext_265_eq = [
    (":method", "CONNECT"),
    (":protocol", "websocket"),
    (":scheme", "https"),
    (":path", "/chat"),
    (":authority", auth_265.as_str()),
    ("host", auth_265.as_str()),
  ];
  assert_eq!(
    check_both(&ext_265_eq),
    (Err(H3Error::MessageError), Ok(()))
  );
}

#[test]
fn lowercase_field_name_table_matches_tchar_without_uppercase() {
  for b in 0u8..=255 {
    let expected = http_semantics::grammar::is_token(&[b]) && !b.is_ascii_uppercase();
    assert_eq!(
      is_lower_tchar(b),
      expected,
      "LOWER_TCHAR mismatch at byte 0x{b:02x}"
    );
  }
  assert!(!is_lowercase_field_name(b""));
  assert!(is_lowercase_field_name(b"content-length"));
  assert!(!is_lowercase_field_name(b"Content-Length"));
}

#[test]
fn plain_connect_requires_valid_port() {
  let check_both = |pairs: &[(&str, &str)]| -> (Result<(), H3Error>, Result<(), H3Error>) {
    let inbound = check(MessageKind::Request, pairs);
    let mut out = OutboundScan::new();
    for &(k, v) in pairs {
      out.observe(k, v.as_bytes());
    }
    let outbound = finish_outbound_request(&out, pairs);
    (inbound, outbound)
  };

  for bad in [
    "example.com",
    "example.com:",
    "example.com:0",
    "[::1]",
    "[::1]:",
    "[::1]:0",
    "example.com:65536",
    ":443",
    "user@example.com:443",
  ] {
    let pairs = [(":method", "CONNECT"), (":authority", bad)];
    assert_eq!(
      check_both(&pairs),
      (Err(H3Error::MessageError), Err(H3Error::MessageError)),
      "plain CONNECT with authority {bad:?} must fail on both inbound and outbound"
    );
  }
  for good in ["[::1]:443", "example.com:443", "127.0.0.1:8080"] {
    let pairs = [(":method", "CONNECT"), (":authority", good)];
    assert_eq!(
      check_both(&pairs),
      (Ok(()), Ok(())),
      "plain CONNECT with authority {good:?} must succeed on both inbound and outbound"
    );
  }
}

#[test]
fn plain_connect_authority_before_method_with_port_ok() {
  let pairs = [(":authority", "example.com:443"), (":method", "CONNECT")];
  assert!(check(MessageKind::Request, &pairs).is_ok());
  let mut out = OutboundScan::new();
  for &(k, v) in &pairs {
    out.observe(k, v.as_bytes());
  }
  assert!(finish_outbound_request(&out, &pairs).is_ok());
}

#[test]
fn plain_connect_authority_before_method_without_port_is_error() {
  let pairs = [(":authority", "example.com"), (":method", "CONNECT")];
  assert_eq!(
    check(MessageKind::Request, &pairs).unwrap_err(),
    H3Error::MessageError
  );
  let mut out = OutboundScan::new();
  for &(k, v) in &pairs {
    out.observe(k, v.as_bytes());
  }
  assert_eq!(
    finish_outbound_request(&out, &pairs).unwrap_err(),
    H3Error::MessageError
  );
}
