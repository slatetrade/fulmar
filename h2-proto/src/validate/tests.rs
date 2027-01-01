#[cfg(not(any(feature = "alloc", feature = "std")))]
extern crate std;

use super::*;
use crate::{
  continuation::{AssemblyOutput, ContinuationAssembler},
  error::H2Error,
  frame::{ContinuationFrame, HeadersFrame},
  hpack::{Decoder, Encoder, IndexingPolicy},
  stream_id::StreamId,
};

fn check(kind: MessageKind, fields: &[(&str, &str)]) -> Result<ValidatedMeta, ValidationError> {
  check_with(kind, ValidationConfig::new(), fields)
}

fn check_with(
  kind: MessageKind,
  config: ValidationConfig,
  fields: &[(&str, &str)],
) -> Result<ValidatedMeta, ValidationError> {
  let mut v = HeaderValidator::new(kind, config);
  for &(n, val) in fields {
    let _ = v.observe(n.as_bytes(), val.as_bytes(), Tag::NONE);
  }
  v.finish()
}

#[test]
fn valid_standard_requests_and_meta() {
  let meta = check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/index.html?a=1&b=2"),
      ("accept", "*/*"),
      ("te", "trailers"),
    ],
  )
  .expect("valid GET");
  assert!(!meta.method_head());
  assert!(!meta.is_connect());
  assert!(!meta.is_extended_connect());
  assert!(!meta.is_any_connect());
  assert_eq!(meta.status_code(), None);
  assert_eq!(meta.content_length(), None);

  // HEAD request with Content-Length.
  let head = check(
    MessageKind::Request,
    &[
      (":path", "/doc"),
      (":scheme", "http"),
      (":method", "HEAD"),
      ("content-length", "0"),
    ],
  )
  .expect("valid HEAD in arbitrary pseudo order");
  assert!(head.method_head());
  assert_eq!(head.content_length(), Some(0));

  // OPTIONS * without :authority.
  check(
    MessageKind::Request,
    &[(":method", "OPTIONS"), (":scheme", "http"), (":path", "*")],
  )
  .expect("valid OPTIONS *");

  // OPTIONS * with empty Host and no :authority.
  check(
    MessageKind::Request,
    &[
      (":method", "OPTIONS"),
      (":scheme", "http"),
      (":path", "*"),
      ("host", ""),
    ],
  )
  .expect("valid OPTIONS * with empty host");

  // Non-http scheme allows empty :path and userinfo in :authority.
  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "ftp"),
      (":authority", "alice:secret@ftp.example.com:21"),
      (":path", ""),
      ("host", "ftp.example.com:21"),
    ],
  )
  .expect("valid non-http request");
}

#[test]
fn field_name_and_value_validity_rfc9113_8_2_1() {
  // Uppercase regular field name rejected.
  assert_eq!(
    check(MessageKind::Trailers, &[("X-Upper", "ok")],).unwrap_err(),
    ValidationError::InvalidFieldName
  );
  // Empty field name rejected.
  assert_eq!(
    check(MessageKind::Trailers, &[("", "ok")]).unwrap_err(),
    ValidationError::InvalidFieldName
  );
  // Colon inside regular field name rejected.
  assert_eq!(
    check(MessageKind::Trailers, &[("a:b", "ok")]).unwrap_err(),
    ValidationError::InvalidFieldName
  );
  // Space / CTL in regular field name rejected.
  assert_eq!(
    check(MessageKind::Trailers, &[("bad name", "ok")]).unwrap_err(),
    ValidationError::InvalidFieldName
  );
  // Leading / trailing SP or HTAB in value rejected.
  for bad_val in [" leading", "trailing ", "\tlead", "trail\t"] {
    assert_eq!(
      check(MessageKind::Trailers, &[("x-a", bad_val)]).unwrap_err(),
      ValidationError::InvalidFieldValue
    );
  }
  // NUL / CR / LF / DEL in value rejected.
  for bad_val in [
    &b"a\x00b"[..],
    &b"a\rb"[..],
    &b"a\nb"[..],
    &b"a\x7fb"[..],
    &b"a\x01b"[..],
  ] {
    let err = validate_slice(
      MessageKind::Trailers,
      ValidationConfig::new(),
      &[(b"x-a", bad_val)],
    )
    .unwrap_err();
    assert_eq!(err, ValidationError::InvalidFieldValue);
    assert_eq!(err.to_h2(), H2Error::ProtocolError);
  }
  // Interior SP/HTAB, empty value, and obs-text (0x80..=0xFF) accepted.
  validate_slice(
    MessageKind::Trailers,
    ValidationConfig::new(),
    &[
      (b"x-empty", b""),
      (b"x-mid", b"a \t b"),
      (b"x-obs", &[b'v', 0x80, 0xff]),
    ],
  )
  .expect("valid values");
}

#[test]
fn connection_specific_and_te_rules_rfc9113_8_2_2() {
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
          (":path", "/"),
          (forbidden, "close"),
        ],
      )
      .unwrap_err(),
      ValidationError::ConnectionSpecificHeader
    );
    assert_eq!(
      check(MessageKind::Trailers, &[(forbidden, "1")]).unwrap_err(),
      ValidationError::ConnectionSpecificHeader
    );
  }

  // TE: trailers (ASCII case-insensitive, comma-combined per RFC 9110 §5.3/§10.1.4)
  // valid only in Request.
  for ok_te in [
    "trailers",
    "Trailers",
    "TRAILERS",
    "trailers, Trailers",
    "trailers , , trailers",
    ",trailers",
  ] {
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("te", ok_te),
      ],
    )
    .expect("te: trailers allowed in inbound request");
  }
  // Section-wide inbound TE: empty line followed by `te: Trailers` passes (RFC 9110 §5.2/§5.6.1.2).
  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":path", "/"),
      ("te", ""),
      ("te", "Trailers"),
    ],
  )
  .expect("empty inbound te line followed by te: Trailers passes");

  // Outbound TE requires exactly one line equal to `"trailers"`.
  check_with(
    MessageKind::Request,
    ValidationConfig::outbound(),
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "example.com"),
      (":path", "/"),
      ("te", "trailers"),
    ],
  )
  .expect("outbound single exact te: trailers ok");
  for bad_out_te in [
    "trailers, trailers",
    "trailers, Trailers",
    "Trailers",
    ",trailers",
  ] {
    assert_eq!(
      check_with(
        MessageKind::Request,
        ValidationConfig::outbound(),
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":authority", "example.com"),
          (":path", "/"),
          ("te", bad_out_te),
        ],
      )
      .unwrap_err(),
      ValidationError::InvalidTeHeader,
      "outbound should reject te: {bad_out_te}"
    );
  }
  assert_eq!(
    check_with(
      MessageKind::Request,
      ValidationConfig::outbound(),
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        ("te", "trailers"),
        ("te", "trailers"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidTeHeader
  );

  // TE with any other value or no substantive member rejected.
  for bad_te in ["trailers, deflate", "gzip", "", ",", ",,"] {
    assert_eq!(
      check(
        MessageKind::Request,
        &[
          (":method", "GET"),
          (":scheme", "https"),
          (":path", "/"),
          ("te", bad_te),
        ],
      )
      .unwrap_err(),
      ValidationError::InvalidTeHeader
    );
  }

  // TE rejected in Response, Interim, and Trailers.
  assert_eq!(
    check(
      MessageKind::Response,
      &[(":status", "200"), ("te", "trailers")]
    )
    .unwrap_err(),
    ValidationError::InvalidTeHeader
  );
  assert_eq!(
    check(
      MessageKind::Interim,
      &[(":status", "100"), ("te", "trailers")]
    )
    .unwrap_err(),
    ValidationError::InvalidTeHeader
  );
  assert_eq!(
    check(MessageKind::Trailers, &[("te", "trailers")]).unwrap_err(),
    ValidationError::InvalidTeHeader
  );
}

#[test]
fn pseudo_header_order_uniqueness_and_role_rules() {
  // Pseudo after regular field.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        ("x-a", "1"),
        (":path", "/"),
      ],
    )
    .unwrap_err(),
    ValidationError::PseudoAfterRegular
  );

  // Unknown pseudo-header.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":unknown", "1"),
      ],
    )
    .unwrap_err(),
    ValidationError::UnknownPseudoHeader
  );

  // Uppercase pseudo-header rejected as unknown.
  assert_eq!(
    check(MessageKind::Response, &[(":STATUS", "200")]).unwrap_err(),
    ValidationError::UnknownPseudoHeader
  );

  // Duplicate pseudo-headers.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
      ],
    )
    .unwrap_err(),
    ValidationError::DuplicatePseudoHeader
  );
  assert_eq!(
    check(
      MessageKind::Response,
      &[(":status", "200"), (":status", "200")]
    )
    .unwrap_err(),
    ValidationError::DuplicatePseudoHeader
  );

  // Misplaced pseudo-headers.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        (":status", "200"),
      ],
    )
    .unwrap_err(),
    ValidationError::MisplacedPseudoHeader
  );
  assert_eq!(
    check(
      MessageKind::Response,
      &[(":status", "200"), (":method", "GET")]
    )
    .unwrap_err(),
    ValidationError::MisplacedPseudoHeader
  );
  assert_eq!(
    check(MessageKind::Trailers, &[(":status", "200")]).unwrap_err(),
    ValidationError::MisplacedPseudoHeader
  );

  // Missing mandatory request pseudo-headers.
  assert_eq!(
    check(
      MessageKind::Request,
      &[(":scheme", "https"), (":path", "/")]
    )
    .unwrap_err(),
    ValidationError::MissingPseudoHeader
  );
  assert_eq!(
    check(MessageKind::Request, &[(":method", "GET"), (":path", "/")]).unwrap_err(),
    ValidationError::MissingPseudoHeader
  );
  assert_eq!(
    check(
      MessageKind::Request,
      &[(":method", "GET"), (":scheme", "https")]
    )
    .unwrap_err(),
    ValidationError::MissingPseudoHeader
  );
}

#[test]
fn path_authority_and_host_consistency_rules() {
  // Empty :path forbidden on http/https.
  assert_eq!(
    check(
      MessageKind::Request,
      &[(":method", "GET"), (":scheme", "http"), (":path", "")],
    )
    .unwrap_err(),
    ValidationError::InvalidPath
  );
  // Asterisk :path forbidden for non-OPTIONS.
  assert_eq!(
    check(
      MessageKind::Request,
      &[(":method", "GET"), (":scheme", "https"), (":path", "*")],
    )
    .unwrap_err(),
    ValidationError::InvalidPath
  );
  // Fragment in :path rejected.
  assert_eq!(
    check(
      MessageKind::Request,
      &[(":method", "GET"), (":scheme", "https"), (":path", "/a#b")],
    )
    .unwrap_err(),
    ValidationError::InvalidPath
  );
  // Relative :path rejected on http/https.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "relative")
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidPath
  );

  // Userinfo in :authority forbidden on http/https even when :authority precedes :scheme.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":authority", "user@example.com"),
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidAuthority
  );

  // Empty :authority rejected.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", ""),
        (":path", "/"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidAuthority
  );

  // Scheme-normalized :authority vs host matches.
  check(
    MessageKind::Request,
    &[
      (":authority", "example.com:80"),
      (":method", "GET"),
      (":scheme", "http"),
      (":path", "/"),
      ("host", "EXAMPLE.COM"),
    ],
  )
  .expect("http default port 80 matches omitted port");

  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "[2001:DB8::1]:443"),
      (":path", "/"),
      ("host", "[2001:db8::1]:"),
    ],
  )
  .expect("https IPv6 case and empty/443 port match");

  // Unreserved percent-encoding normalization (RFC 3986 §6.2.2.2 / RFC 9110 §4.2.3).
  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", "%65xample.%6Frg:443"),
      (":path", "/"),
      ("host", "example.org"),
    ],
  )
  .expect("unreserved percent-encoded reg-name matches");

  // Non-HTTP default port normalization (RFC 1738 §3.2 ftp=21, plus custom default port).
  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "ftp"),
      (":authority", "example.com:21"),
      (":path", "/file"),
      ("host", "example.com"),
    ],
  )
  .expect("ftp default port 21 matches omitted port");
  check_with(
    MessageKind::Request,
    ValidationConfig::inbound().with_default_scheme_port(Some(9000)),
    &[
      (":method", "GET"),
      (":scheme", "custom"),
      (":authority", "example.com:9000"),
      (":path", "/file"),
      ("host", "example.com"),
    ],
  )
  .expect("custom default port matches omitted port");

  // Non-HTTP relative path rejected when authority is present (RFC 3986 §3.3),
  // allowed when authority is absent; empty and query-only paths allowed with authority.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "ftp"),
        (":authority", "files.example"),
        (":path", "reports"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidPath
  );
  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "urn"),
      (":path", "isbn:0451450523"),
    ],
  )
  .expect("relative path allowed without authority on non-http scheme");
  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "ftp"),
      (":authority", "files.example"),
      (":path", "?list"),
    ],
  )
  .expect("query-only path allowed with authority on non-http scheme");
  check(
    MessageKind::Request,
    &[
      (":method", "OPTIONS"),
      (":scheme", "ftp"),
      (":authority", "files.example"),
      (":path", "*"),
    ],
  )
  .expect("OPTIONS * preserved with authority");

  // RFC 3986 §3.3: leading `//` path rejected without authority, allowed with authority.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "foo"),
        (":path", "//example.test/a"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidPath
  );
  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "foo"),
      (":authority", "files.example"),
      (":path", "//double/slash"),
    ],
  )
  .expect("leading // allowed when authority is present");

  // Mismatched port or host rejected.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com:80"),
        (":path", "/"),
        ("host", "example.com"),
      ],
    )
    .unwrap_err(),
    ValidationError::AuthorityHostMismatch
  );
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "a.example.com"),
        (":path", "/"),
        ("host", "b.example.com"),
      ],
    )
    .unwrap_err(),
    ValidationError::AuthorityHostMismatch
  );
  // Empty host mismatches non-empty :authority.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", "example.com"),
        (":path", "/"),
        ("host", ""),
      ],
    )
    .unwrap_err(),
    ValidationError::AuthorityHostMismatch
  );
  // Duplicate host header rejected.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", "example.com"),
        ("host", "example.com"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidHost
  );
}

#[test]
fn plain_connect_and_rfc8441_extended_connect() {
  // Plain CONNECT requires :method=CONNECT + :authority (host:port), no :scheme/:path.
  let meta = check(
    MessageKind::Request,
    &[
      (":method", "CONNECT"),
      (":authority", "proxy.example.com:443"),
    ],
  )
  .expect("valid plain CONNECT");
  assert!(meta.is_connect());
  assert!(!meta.is_extended_connect());
  assert!(meta.is_any_connect());

  // Plain CONNECT without port or with empty port rejected.
  for bad_auth in [
    "proxy.example.com",
    "proxy.example.com:",
    "[::1]",
    "[::1]:",
    "proxy:99999",
  ] {
    assert_eq!(
      check(
        MessageKind::Request,
        &[(":method", "CONNECT"), (":authority", bad_auth)],
      )
      .unwrap_err(),
      ValidationError::InvalidAuthority
    );
  }

  // Plain CONNECT with :scheme or :path rejected.
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":scheme", "https"),
        (":authority", "proxy.example.com:443"),
      ],
    )
    .unwrap_err(),
    ValidationError::MisplacedPseudoHeader
  );

  // Extended CONNECT rejected when disabled (default).
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "server.example.com"),
      ],
    )
    .unwrap_err(),
    ValidationError::ExtendedConnectDisabled
  );

  // Extended CONNECT accepted when enabled (RFC 8441 §5 example).
  let ext_cfg = ValidationConfig::new().with_enable_connect_protocol(true);
  let ext = check_with(
    MessageKind::Request,
    ext_cfg,
    &[
      (":method", "CONNECT"),
      (":protocol", "websocket"),
      (":scheme", "https"),
      (":path", "/chat"),
      (":authority", "server.example.com"),
      ("sec-websocket-version", "13"),
    ],
  )
  .expect("valid RFC 8441 Extended CONNECT");
  assert!(!ext.is_connect());
  assert!(ext.is_extended_connect());
  assert!(ext.is_any_connect());

  // Versioned protocol token (`proto/1.0`) also accepted.
  check_with(
    MessageKind::Request,
    ext_cfg,
    &[
      (":method", "CONNECT"),
      (":protocol", "myproto/1.0"),
      (":scheme", "https"),
      (":path", "/tun"),
      (":authority", "server.example.com:8443"),
    ],
  )
  .expect("valid versioned :protocol");

  // Extended CONNECT missing :authority or :scheme or :path rejected.
  assert_eq!(
    check_with(
      MessageKind::Request,
      ext_cfg,
      &[
        (":method", "CONNECT"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
      ],
    )
    .unwrap_err(),
    ValidationError::MissingPseudoHeader
  );
  // :protocol with non-CONNECT method rejected.
  assert_eq!(
    check_with(
      MessageKind::Request,
      ext_cfg,
      &[
        (":method", "GET"),
        (":protocol", "websocket"),
        (":scheme", "https"),
        (":path", "/chat"),
        (":authority", "server.example.com"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidProtocol
  );
  // Plain CONNECT still works when Extended CONNECT is enabled.
  let plain = check_with(
    MessageKind::Request,
    ext_cfg,
    &[(":method", "CONNECT"), (":authority", "[::1]:443")],
  )
  .expect("plain CONNECT remains valid when Extended CONNECT enabled");
  assert!(plain.is_connect());
}

#[test]
fn response_status_101_interim_and_bodiless_rules() {
  // 101 Switching Protocols forbidden in HTTP/2 (RFC 9113 §8.6).
  assert_eq!(status_is_interim(b"101"), None);
  assert_eq!(
    check(MessageKind::Interim, &[(":status", "101")]).unwrap_err(),
    ValidationError::InvalidStatus
  );
  assert_eq!(
    check(MessageKind::ResponseAny, &[(":status", "101")]).unwrap_err(),
    ValidationError::InvalidStatus
  );

  // Valid interim 100 & 103.
  assert_eq!(status_is_interim(b"100"), Some(true));
  assert_eq!(status_is_interim(b"103"), Some(true));
  let m103 = check(
    MessageKind::Interim,
    &[(":status", "103"), ("link", "</a.css>; rel=preload")],
  )
  .expect("valid 103");
  assert_eq!(m103.status_code(), Some(103));
  assert!(m103.is_interim());
  assert!(!m103.is_2xx());
  assert!(m103.is_bodiless_response(false));

  // ResponseAny classifies both interim and final cleanly in one pass.
  let any_100 = check(MessageKind::ResponseAny, &[(":status", "100")]).expect("100");
  assert!(any_100.is_interim());
  let any_200 = check(MessageKind::ResponseAny, &[(":status", "200")]).expect("200");
  assert!(!any_200.is_interim());
  assert!(any_200.is_2xx());
  assert!(!any_200.is_bodiless_response(false));
  assert!(any_200.is_bodiless_response(true));
  assert!(any_200.ignores_content_length(false, true));
  assert!(!any_200.ignores_content_length(false, false));

  // 204 and 304 are bodiless even with non-zero content-length.
  let m204 = check(
    MessageKind::Response,
    &[(":status", "204"), ("content-length", "42")],
  )
  .expect("204 with CL");
  assert_eq!(m204.content_length(), Some(42));
  assert!(m204.is_bodiless_response(false));
  assert!(m204.ignores_content_length(false, false));

  // Class mismatches and malformed statuses rejected.
  assert_eq!(
    check(MessageKind::Response, &[(":status", "100")]).unwrap_err(),
    ValidationError::InvalidStatus
  );
  assert_eq!(
    check(MessageKind::Interim, &[(":status", "200")]).unwrap_err(),
    ValidationError::InvalidStatus
  );
  for bad in ["99", "099", "0200", "600", "999", "2000", "2xx", ""] {
    assert_eq!(status_is_interim(bad.as_bytes()), None);
    assert!(!status_is_2xx(bad.as_bytes()));
    assert_eq!(
      check(MessageKind::ResponseAny, &[(":status", bad)]).unwrap_err(),
      ValidationError::InvalidStatus
    );
  }
}

#[test]
fn content_length_consistency_rules() {
  // Identical repeated content-length accepted.
  let m = check(
    MessageKind::Request,
    &[
      (":method", "POST"),
      (":scheme", "https"),
      (":path", "/upload"),
      ("content-length", "1234"),
      ("content-length", "1234"),
    ],
  )
  .expect("identical repeated CL");
  assert_eq!(m.content_length(), Some(1234));

  // Disagreeing content-length rejected.
  assert_eq!(
    check(
      MessageKind::Response,
      &[
        (":status", "200"),
        ("content-length", "10"),
        ("content-length", "11"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidContentLength
  );

  // Non-digit / signed / comma-separated / overflow rejected.
  for bad_cl in [
    "",
    "+10",
    "-1",
    "10, 10",
    "12a",
    "99999999999999999999999999",
  ] {
    assert_eq!(
      check(
        MessageKind::Response,
        &[(":status", "200"), ("content-length", bad_cl)]
      )
      .unwrap_err(),
      ValidationError::InvalidContentLength
    );
  }
}

#[test]
fn validate_headers_supplier_and_end_to_end_continuation_hpack_pipeline() {
  let req: [(&str, &str); 5] = [
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "api.example.com:443"),
    (":path", "/v1/items"),
    ("content-length", "5"),
  ];
  let meta = validate_headers(MessageKind::Request, ValidationConfig::new(), &req)
    .expect("outbound headers valid");
  assert_eq!(meta.content_length(), Some(5));

  // Encode with HPACK (bare fixed buffers), split across HEADERS + CONTINUATION,
  // reassemble via ContinuationAssembler, decode with HPACK, and validate!
  let mut enc_wire = [0u8; 256];
  let mut enc = Encoder::disabled();
  let mut pos = 0usize;
  for &(n, v) in &req {
    let written = enc
      .encode_field(
        n.as_bytes(),
        v.as_bytes(),
        IndexingPolicy::WithoutIndexing,
        &mut enc_wire[pos..],
      )
      .expect("encode");
    pos += written;
  }
  let encoded = &enc_wire[..pos];
  let mid = encoded.len() / 2;

  let sid = StreamId::new(1).expect("sid");
  let h = HeadersFrame::new(sid, &encoded[..mid], false, false).expect("h");
  let c = ContinuationFrame::new(sid, &encoded[mid..], true).expect("c");

  let mut asm_buf = [0u8; 256];
  let mut asm = ContinuationAssembler::from_buffer(&mut asm_buf);
  assert_eq!(asm.push_headers(&h), Ok(AssemblyOutput::InProgress));
  let blk = asm
    .push_continuation(&c)
    .expect("complete")
    .try_unwrap_complete()
    .expect("complete");

  let mut dec = Decoder::disabled();
  let mut scratch = [0u8; 128];
  let mut validator = HeaderValidator::for_kind(MessageKind::Request);
  dec
    .decode_into(blk.block(), &mut scratch, |field| {
      let _ = validator.observe(field.name(), field.value(), Tag::NONE);
    })
    .expect("hpack decode");
  let decoded_meta = validator.finish().expect("semantic validation");
  assert_eq!(decoded_meta, meta);
}

#[test]
fn outbound_sender_must_rules_rfc9113_and_rfc9110() {
  let out = ValidationConfig::outbound();

  // Outbound HTTP(S) request MUST include non-empty :authority.
  assert_eq!(
    check_with(
      MessageKind::Request,
      out,
      &[(":method", "GET"), (":scheme", "https"), (":path", "/")],
    )
    .unwrap_err(),
    ValidationError::MissingPseudoHeader
  );
  // Outbound HTTP(S) request with Host alone (no :authority) rejected.
  assert_eq!(
    check_with(
      MessageKind::Request,
      out,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", "example.com"),
      ],
    )
    .unwrap_err(),
    ValidationError::AuthorityHostMismatch
  );
  // Outbound HTTP(S) request with empty Host and no :authority rejected.
  assert_eq!(
    check_with(
      MessageKind::Request,
      out,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":path", "/"),
        ("host", ""),
      ],
    )
    .unwrap_err(),
    ValidationError::MissingPseudoHeader
  );
  // Outbound non-HTTP request without :authority requires empty Host (RFC 9110 §7.2).
  assert_eq!(
    check_with(
      MessageKind::Request,
      out,
      &[
        (":method", "GET"),
        (":scheme", "file"),
        (":path", "/manual"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidHost
  );
  check_with(
    MessageKind::Request,
    out,
    &[
      (":method", "GET"),
      (":scheme", "urn"),
      (":path", "isbn:0451450523"),
      ("host", ""),
    ],
  )
  .expect("outbound authority-less non-http with empty host allowed");

  // Outbound 1xx, 204, and 2xx CONNECT responses MUST NOT carry Content-Length.
  assert_eq!(
    check_with(
      MessageKind::Interim,
      out,
      &[(":status", "103"), ("content-length", "0")],
    )
    .unwrap_err(),
    ValidationError::InvalidContentLength
  );
  assert_eq!(
    check_with(
      MessageKind::Response,
      out,
      &[(":status", "204"), ("content-length", "0")],
    )
    .unwrap_err(),
    ValidationError::InvalidContentLength
  );
  assert_eq!(
    check_with(
      MessageKind::Response,
      out.with_response_to_connect(true),
      &[(":status", "200"), ("content-length", "0")],
    )
    .unwrap_err(),
    ValidationError::InvalidContentLength
  );
  // Outbound 304 and HEAD (200) responses MAY carry Content-Length.
  check_with(
    MessageKind::Response,
    out,
    &[(":status", "304"), ("content-length", "42")],
  )
  .expect("304 may carry content-length");
  check_with(
    MessageKind::Response,
    out,
    &[(":status", "200"), ("content-length", "42")],
  )
  .expect("200 may carry content-length");

  // Outbound duplicate Content-Length and trailing Content-Length rejected.
  assert_eq!(
    check_with(
      MessageKind::Response,
      out,
      &[
        (":status", "200"),
        ("content-length", "7"),
        ("content-length", "7"),
      ],
    )
    .unwrap_err(),
    ValidationError::InvalidContentLength
  );
  assert_eq!(
    check_with(MessageKind::Trailers, out, &[("content-length", "7")]).unwrap_err(),
    ValidationError::InvalidContentLength
  );
  // Inbound trailers still tolerate content-length, host, and other fields;
  // outbound trailers enforce h1-proto's 8-field forbidden trailer list:
  // content-length, transfer-encoding, host, connection, upgrade, expect, te, trailer.
  assert_eq!(
    check_with(MessageKind::Trailers, out, &[("host", "example.test")]).unwrap_err(),
    ValidationError::InvalidHost
  );
  for bad_trailer in ["expect", "trailer"] {
    assert_eq!(
      check_with(MessageKind::Trailers, out, &[(bad_trailer, "x")]).unwrap_err(),
      ValidationError::ProhibitedTrailerField
    );
  }
  check_with(
    MessageKind::Trailers,
    out,
    &[
      ("content-type", "text/plain"),
      ("cache-control", "no-store"),
      ("x-digest", "sha-256=abc"),
    ],
  )
  .expect("non-forbidden outbound trailers allowed");
  check(
    MessageKind::Trailers,
    &[
      ("content-length", "7"),
      ("host", "example.test"),
      ("content-type", "text/plain"),
    ],
  )
  .expect("inbound trailers tolerate CL, host, and content-type");

  // Inbound 2xx CONNECT responses MUST ignore malformed/conflicting Content-Length
  // (RFC 9110 §9.3.6), while non-2xx CONNECT responses still validate it.
  let in_connect = ValidationConfig::inbound().with_response_to_connect(true);
  for kind in [MessageKind::Response, MessageKind::ResponseAny] {
    let ok_200 = check_with(
      kind,
      in_connect,
      &[
        (":status", "200"),
        ("content-length", "not-a-number"),
        ("content-length", "99999999999999999999999999"),
      ],
    )
    .expect("inbound 2xx CONNECT ignores Content-Length");
    assert_eq!(ok_200.status_code(), Some(200));
    assert_eq!(ok_200.content_length(), None);

    assert_eq!(
      check_with(
        kind,
        in_connect,
        &[(":status", "403"), ("content-length", "not-a-number")],
      )
      .unwrap_err(),
      ValidationError::InvalidContentLength
    );
  }
}

#[test]
fn connect_host_without_port_and_port_zero_rules() {
  // RFC 9110 §9.3.6 — plain CONNECT with Host omitting the port matches on
  // normalized host; different host or different explicit port is refused.
  check(
    MessageKind::Request,
    &[
      (":method", "CONNECT"),
      (":authority", "server.example.com:80"),
      ("host", "server.example.com"),
    ],
  )
  .expect("CONNECT with port-less Host matches");

  check(
    MessageKind::Request,
    &[
      (":method", "CONNECT"),
      (":authority", "server.example.com:80"),
      ("host", "SERVER.EXAMPLE.COM:80"),
    ],
  )
  .expect("CONNECT with matching explicit port matches");

  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":authority", "server.example.com:80"),
        ("host", "other.example.com"),
      ],
    )
    .unwrap_err(),
    ValidationError::AuthorityHostMismatch
  );
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "CONNECT"),
        (":authority", "server.example.com:80"),
        ("host", "server.example.com:443"),
      ],
    )
    .unwrap_err(),
    ValidationError::AuthorityHostMismatch
  );

  // Plain CONNECT refuses port 0 (including leading-zero forms).
  for zero_port in ["host:0", "host:00000", "[::1]:0", "[::1]:00000"] {
    assert_eq!(
      check(
        MessageKind::Request,
        &[(":method", "CONNECT"), (":authority", zero_port)],
      )
      .unwrap_err(),
      ValidationError::InvalidAuthority
    );
  }
}

#[test]
fn authority_inline_host_limit_port_bounds_and_outbound_options_asterisk() {
  // 256 normalized octets with matching Host passes; 257 with Host is refused
  // without falling back to a hash digest; 257 without Host passes.
  let h256_lower = [b'a'; INLINE_HOST_CAP];
  let h256_upper = [b'A'; INLINE_HOST_CAP];
  let h256_lo = core::str::from_utf8(&h256_lower).expect("ascii");
  let h256_hi = core::str::from_utf8(&h256_upper).expect("ascii");
  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", h256_lo),
      (":path", "/"),
      ("host", h256_hi),
    ],
  )
  .expect("256-octet host matches Host");

  let h257 = [b'a'; INLINE_HOST_CAP + 1];
  let h257_str = core::str::from_utf8(&h257).expect("ascii");
  assert_eq!(
    check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", h257_str),
        (":path", "/"),
        ("host", h257_str),
      ],
    )
    .unwrap_err(),
    ValidationError::AuthorityHostMismatch
  );
  check(
    MessageKind::Request,
    &[
      (":method", "GET"),
      (":scheme", "https"),
      (":authority", h257_str),
      (":path", "/"),
    ],
  )
  .expect("257-octet :authority without Host accepted");

  // Port > 65535 refused for http and https (in :authority and in Host).
  for scheme in ["http", "https"] {
    assert_eq!(
      check(
        MessageKind::Request,
        &[
          (":method", "GET"),
          (":scheme", scheme),
          (":authority", "example.com:65536"),
          (":path", "/"),
        ],
      )
      .unwrap_err(),
      ValidationError::InvalidAuthority
    );
    assert_eq!(
      check(
        MessageKind::Request,
        &[
          (":method", "GET"),
          (":scheme", scheme),
          (":path", "/"),
          ("host", "example.com:65536"),
        ],
      )
      .unwrap_err(),
      ValidationError::InvalidHost
    );
  }

  // Outbound OPTIONS * with only Host (no :authority) is allowed.
  check_with(
    MessageKind::Request,
    ValidationConfig::outbound(),
    &[
      (":method", "OPTIONS"),
      (":scheme", "https"),
      (":path", "*"),
      ("host", "example.com"),
    ],
  )
  .expect("outbound OPTIONS * with Host only allowed");
  assert_eq!(
    check_with(
      MessageKind::Request,
      ValidationConfig::outbound(),
      &[(":method", "OPTIONS"), (":scheme", "https"), (":path", "*")],
    )
    .unwrap_err(),
    ValidationError::MissingPseudoHeader
  );
}

#[test]
fn authority_diff_table_against_uri_proto() {
  // `:authority` edge cases across http/https, non-http schemes, and plain
  // CONNECT.
  // (input, valid_https, valid_other_scheme, valid_connect)
  let cases: &[(&str, bool, bool, bool)] = &[
    ("", false, true, false),
    (":", false, true, false),
    (":80", false, true, false),
    ("user@", false, true, false),
    ("user@:80", false, true, false),
    ("user:pw@example.com", false, true, false),
    ("user:pw@example.com:8080", false, true, false),
    ("a", true, true, false),
    ("example.com", true, true, false),
    ("example.com:", true, true, false),
    ("example.com:0", true, true, false),
    ("example.com:00000", true, true, false),
    ("example.com:00443", true, true, true),
    ("example.com:65535", true, true, true),
    ("example.com:65536", false, true, false),
    ("example.com:99999", false, true, false),
    ("127.0.0.1", true, true, false),
    ("127.0.0.1:8080", true, true, true),
    ("[::1]", true, true, false),
    ("[::1]:", true, true, false),
    ("[::1]:0", true, true, false),
    ("[::1]:443", true, true, true),
    ("[1:2:3:4:5:6:7:8]:80", true, true, true),
    ("[::ffff:1.2.3.4]:443", true, true, true),
    ("[v1.x]", true, true, false),
    ("[v1.x]:80", true, true, true),
    ("%41.example", true, true, false),
    ("%2f.example", true, true, false),
    ("%zz.example", false, false, false),
    ("a:b:c", false, false, false),
    ("example.com:80a", false, false, false),
    ("example.com/path", false, false, false),
    ("example.com#frag", false, false, false),
    ("[::1]extra", false, false, false),
    ("[:1]", false, false, false),
    ("user@host@other", false, false, false),
  ];

  for &(input, ok_https, ok_other, ok_connect) in cases {
    let https_res = check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "https"),
        (":authority", input),
        (":path", "/"),
      ],
    );
    assert_eq!(
      https_res.is_ok(),
      ok_https,
      "https authority {input:?}: got {https_res:?}"
    );

    let other_res = check(
      MessageKind::Request,
      &[
        (":method", "GET"),
        (":scheme", "custom"),
        (":authority", input),
        (":path", "/"),
      ],
    );
    assert_eq!(
      other_res.is_ok(),
      ok_other,
      "other-scheme authority {input:?}: got {other_res:?}"
    );

    let connect_res = check(
      MessageKind::Request,
      &[(":method", "CONNECT"), (":authority", input)],
    );
    assert_eq!(
      connect_res.is_ok(),
      ok_connect,
      "CONNECT authority {input:?}: got {connect_res:?}"
    );
  }
}

#[test]
fn the_static_table_has_the_tags_of_its_octets() {
  for (index, &tag) in STATIC_TAGS.iter().enumerate().skip(1) {
    let (name, value) = crate::hpack::static_table::entry(index).expect("entry");
    assert_eq!(tag, tag_of(name, value), "entry {index}");
  }
  assert_eq!(STATIC_TAGS[0], Tag::NONE);
}

#[test]
fn a_long_authority_is_compared_by_its_host() {
  // Too long to be held as it is, and its host is not.
  let user = "u".repeat(INLINE_HOST_CAP);
  let authority = std::format!("{user}@a.example:8080");
  let long = std::format!("{}.example", "a".repeat(INLINE_HOST_CAP));
  for (authority, host, is_right) in [
    (&authority[..], "A.example:8080", true),
    (&authority, "a.example:8081", false),
    (&authority, "b.example:8080", false),
    (&long, &long, false),
    (&long[1..], &long[1..], false),
    (&long[8..], &long[8..], true),
  ] {
    let head = [
      (":method", "GET"),
      (":scheme", "coap"),
      (":path", "/"),
      (":authority", authority),
      ("host", host),
    ];
    let verdict = check(MessageKind::Request, &head);
    let wrong = Err(ValidationError::AuthorityHostMismatch);
    if is_right {
      assert!(verdict.is_ok(), "{host}: {verdict:?}");
    } else {
      assert_eq!(verdict, wrong, "{host}");
    }
  }
}

mod known {
  use proptest::prelude::*;

  use super::*;

  /// Right and wrong fields for every rule of RFC 9113 §8.2 and §8.3, and some that are
  /// right in one message and wrong in another.
  const LINES: &[(&str, &str)] = &[
    (":method", "GET"),
    (":method", "CONNECT"),
    (":method", "OPTIONS"),
    (":method", "HEAD"),
    (":method", "NO TOKEN"),
    (":scheme", "https"),
    (":scheme", "HTTP"),
    (":scheme", "ws"),
    (":scheme", "coap"),
    (":scheme", "1x"),
    (":path", "/"),
    (":path", "//a"),
    (":path", "*"),
    (":path", ""),
    (":path", "?q"),
    (":path", "a/b"),
    (":path", "/a b"),
    (":authority", "a.example"),
    (":authority", "a.example:443"),
    (":authority", "a.example:0"),
    (":authority", "a.example:99999"),
    (":authority", "user@a.example"),
    (":authority", ""),
    (":authority", "a b"),
    (":status", "200"),
    (":status", "100"),
    (":status", "204"),
    (":status", "101"),
    (":status", "99"),
    (":protocol", "websocket"),
    (":protocol", "no token"),
    (":unknown", "x"),
    ("host", "A.EXAMPLE"),
    ("host", "a.example:443"),
    ("host", "b.example"),
    ("host", ""),
    ("host", "a b"),
    ("te", "trailers"),
    ("te", "Trailers, "),
    ("te", ","),
    ("te", "gzip"),
    ("content-length", "5"),
    ("content-length", "0"),
    ("content-length", "05"),
    ("content-length", "x"),
    ("connection", "close"),
    ("transfer-encoding", "chunked"),
    ("expect", "100-continue"),
    ("trailer", "x-sum"),
    ("accept", "*/*"),
    ("X-Upper", "x"),
    ("", "x"),
    ("x name", "x"),
    ("x-space", " x"),
    ("x-line", "a\nb"),
    ("x-empty", ""),
  ];

  /// The verdict, and the tags. With `known`, those stand for the octets.
  fn verdict(
    mut validator: HeaderValidator,
    head: &[(&str, &str)],
    known: Option<&[Tag]>,
  ) -> (Result<ValidatedMeta, ValidationError>, std::vec::Vec<Tag>) {
    let tags = head.iter().enumerate().map(|(at, (name, value))| {
      let tag = known.map_or(Tag::NONE, |known| known[at]);
      validator.observe(name.as_bytes(), value.as_bytes(), tag)
    });
    let tags = tags.collect();
    (validator.finish(), tags)
  }

  proptest! {
    #![proptest_config(ProptestConfig {
      cases: if cfg!(miri) { 40 } else { 20_000 },
      failure_persistence: None,
      ..ProptestConfig::default()
    })]

    #[test]
    fn a_known_field_gives_the_verdict_of_one_written_out(
      start in 0usize..=4,
      lines in prop::collection::vec(0..LINES.len(), 0..=6),
      kind in 0usize..5,
      is_outbound in any::<bool>(),
      takes_connect in any::<bool>(),
      answers_connect in any::<bool>(),
    ) {
      // Often a head that is right so far.
      let right = [LINES[0], LINES[5], LINES[17], LINES[10]];
      let mut head = right[..start].to_vec();
      head.extend(lines.iter().map(|&line| LINES[line]));
      let kind = [
        MessageKind::Request,
        MessageKind::Response,
        MessageKind::Interim,
        MessageKind::ResponseAny,
        MessageKind::Trailers,
      ][kind];
      let config = if is_outbound {
        ValidationConfig::outbound()
      } else {
        ValidationConfig::inbound()
      };
      let config = config
        .with_enable_connect_protocol(takes_connect)
        .with_response_to_connect(answers_connect);
      let validator = HeaderValidator::new(kind, config);

      let (written_out, tags) = verdict(validator, &head, None);
      for (&(name, value), &tag) in head.iter().zip(&tags) {
        let right = tag_of(name.as_bytes(), value.as_bytes());
        prop_assert!(tag.is_none() || tag == right);
      }
      // As the entries of a table have them, whatever came first there.
      let all: std::vec::Vec<Tag> = head
        .iter()
        .map(|(name, value)| tag_of(name.as_bytes(), value.as_bytes()))
        .collect();
      for known in [&tags, &all] {
        let (by_index, again) = verdict(validator, &head, Some(known));
        prop_assert_eq!(by_index, written_out);
        prop_assert_eq!(&again, &tags);
      }
    }
  }
}

#[test]
fn plain_connect_authority_port_matrix_both_directions() {
  for direction in [ValidationDirection::Inbound, ValidationDirection::Outbound] {
    let cfg = ValidationConfig::new().with_direction(direction);
    for bad in ["example.com", "example.com:", "example.com:0", "[::1]"] {
      assert_eq!(
        validate_slice(
          MessageKind::Request,
          cfg,
          &[(b":method", b"CONNECT"), (b":authority", bad.as_bytes())],
        )
        .unwrap_err(),
        ValidationError::InvalidAuthority,
        "plain CONNECT with {bad:?} must fail in {direction:?}"
      );
    }
    let meta = validate_slice(
      MessageKind::Request,
      cfg,
      &[(b":method", b"CONNECT"), (b":authority", b"[::1]:443")],
    )
    .expect("plain CONNECT with [::1]:443 must pass");
    assert!(meta.is_connect());
  }
}
