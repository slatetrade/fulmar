use super::{
  ProxyOptions,
  connect::{Connect, Reply},
  encode_base64,
};
use fulmar_proto::{ErrorKind, Limit, Origin, RetryClass, Scheme, StatusCode};
use std::collections::HashMap;

#[test]
fn connect_goes_out_like_this() {
  // RFC 7617 §2 example: Aladdin:open sesame
  let auth_opts = ProxyOptions::new("http://Aladdin:open%20sesame@proxy.example:8080").unwrap();
  let origin_https = Origin::parse("https://e.org").unwrap();
  let route = auth_opts.route(&origin_https).unwrap();
  let mut out = Vec::new();
  let _ = Connect::request(&origin_https, route.authorization(), &mut out).unwrap();
  assert_eq!(
    out,
    b"CONNECT e.org:443 HTTP/1.1\r\nhost: e.org:443\r\nproxy-authorization: Basic QWxhZGRpbjpvcGVuIHNlc2FtZQ==\r\n\r\n"
  );

  // Domain without authorization, port 443.
  let mut out = Vec::new();
  let _ = Connect::request(&origin_https, None, &mut out).unwrap();
  assert_eq!(
    out,
    b"CONNECT e.org:443 HTTP/1.1\r\nhost: e.org:443\r\n\r\n"
  );

  // IPv4, port 80, without and with authorization.
  let origin_v4 = Origin::parse("http://127.0.0.1").unwrap();
  let mut out = Vec::new();
  let _ = Connect::request(&origin_v4, None, &mut out).unwrap();
  assert_eq!(
    out,
    b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nhost: 127.0.0.1:80\r\n\r\n"
  );
  let mut out = Vec::new();
  let _ = Connect::request(&origin_v4, Some(b"Bearer tok"), &mut out).unwrap();
  assert_eq!(
    out,
    b"CONNECT 127.0.0.1:80 HTTP/1.1\r\nhost: 127.0.0.1:80\r\nproxy-authorization: Bearer tok\r\n\r\n"
  );

  // IPv6, port 8443, bracketed, without and with authorization.
  let origin_v6 = Origin::new(Scheme::Https, "::1", 8443).unwrap();
  let mut out = Vec::new();
  let _ = Connect::request(&origin_v6, None, &mut out).unwrap();
  assert_eq!(
    out,
    b"CONNECT [::1]:8443 HTTP/1.1\r\nhost: [::1]:8443\r\n\r\n"
  );
  let mut out = Vec::new();
  let _ = Connect::request(&origin_v6, Some(b"Basic eA=="), &mut out).unwrap();
  assert_eq!(
    out,
    b"CONNECT [::1]:8443 HTTP/1.1\r\nhost: [::1]:8443\r\nproxy-authorization: Basic eA==\r\n\r\n"
  );
}

#[test]
fn basic_is_base64() {
  // RFC 4648 §10 test vectors.
  let vectors = [
    ("", ""),
    ("f", "Zg=="),
    ("fo", "Zm8="),
    ("foo", "Zm9v"),
    ("foob", "Zm9vYg=="),
    ("fooba", "Zm9vYmE="),
    ("foobar", "Zm9vYmFy"),
  ];
  for (input, expected) in vectors {
    let mut out = Vec::new();
    encode_base64(input.as_bytes(), &mut out);
    assert_eq!(
      String::from_utf8(out).unwrap(),
      expected,
      "RFC 4648 vector for {input:?}"
    );
  }

  // Decoded user containing `:` is refused (RFC 7617 §2).
  let err = ProxyOptions::new("http://a%3Ab:c@p").unwrap_err();
  assert_eq!(err.option(), "proxy");
  assert!(!err.to_string().contains("a%3Ab"));
  assert!(!format!("{err:?}").contains("a%3Ab"));

  // Decoded password containing `:` is allowed and encoded as `a:b:c` -> `YTpiOmM=`.
  let opts = ProxyOptions::new("http://a:b%3Ac@p").unwrap();
  let origin = Origin::parse("https://example.com").unwrap();
  let route = opts.route(&origin).unwrap();
  assert_eq!(route.authorization(), Some(b"Basic YTpiOmM=".as_slice()));
}

#[test]
fn basic_credentials_refuse_control_bytes() {
  let origin = Origin::parse("https://example.com").unwrap();

  // Percent-encoded ASCII control bytes in username or password are refused without leaking them.
  for bad in [
    "http://user%0A:pass@proxy:8080",
    "http://user%00:pass@proxy:8080",
    "http://user%1F:pass@proxy:8080",
    "http://user%7F:pass@proxy:8080",
    "http://user:pass%0A@proxy:8080",
    "http://user:pass%00@proxy:8080",
    "http://user:pass%0D@proxy:8080",
    "http://user:pass%7F@proxy:8080",
  ] {
    let err = ProxyOptions::new(bad).unwrap_err();
    assert_eq!(err.option(), "proxy", "expected refusal for {bad:?}");
    let disp = err.to_string();
    let dbg = format!("{err:?} {err:#?}");
    assert!(!disp.contains("user") && !disp.contains("pass"));
    assert!(!dbg.contains("user") && !dbg.contains("pass"));
  }

  // Printable UTF-8 and `:` in password remain accepted.
  let utf8_opts = ProxyOptions::new("http://al%C3%A9:s%3A%E2%9C%93@proxy:8080").unwrap();
  let utf8_route = utf8_opts.route(&origin).unwrap();
  let mut expected = b"Basic ".to_vec();
  encode_base64("alé:s:✓".as_bytes(), &mut expected);
  assert_eq!(utf8_route.authorization(), Some(expected.as_slice()));
}

#[test]
fn every_split_of_every_answer() {
  let origin = Origin::parse("https://e.org").unwrap();

  let drive = |wire: &[u8], split_at: usize| -> Result<(usize, Vec<u8>), fulmar_proto::Error> {
    let mut req = Vec::new();
    let mut conn = Connect::request(&origin, None, &mut req).unwrap();
    let mut buf = Vec::new();
    let mut total_consumed = 0usize;

    let parts = [&wire[..split_at], &wire[split_at..]];
    for part in parts {
      buf.extend_from_slice(part);
      loop {
        match conn.answer(&buf)? {
          Reply::Need => break,
          Reply::Interim(n) => {
            assert!(n > 0 && n <= buf.len());
            buf.drain(..n);
            total_consumed += n;
          }
          Reply::Open(n) => {
            assert!(n > 0 && n <= buf.len());
            buf.drain(..n);
            total_consumed += n;
            return Ok((total_consumed, buf));
          }
        }
      }
    }
    Err(conn.eof())
  };

  let drive_byte_by_byte = |wire: &[u8]| -> Result<(usize, Vec<u8>), fulmar_proto::Error> {
    let mut req = Vec::new();
    let mut conn = Connect::request(&origin, None, &mut req).unwrap();
    let mut buf = Vec::new();
    let mut total_consumed = 0usize;

    for (idx, &b) in wire.iter().enumerate() {
      buf.push(b);
      loop {
        match conn.answer(&buf)? {
          Reply::Need => break,
          Reply::Interim(n) => {
            assert!(n > 0 && n <= buf.len());
            buf.drain(..n);
            total_consumed += n;
          }
          Reply::Open(n) => {
            assert!(n > 0 && n <= buf.len());
            buf.drain(..n);
            total_consumed += n;
            buf.extend_from_slice(&wire[idx + 1..]);
            return Ok((total_consumed, buf));
          }
        }
      }
    }
    Err(conn.eof())
  };

  // 1. 200 OK
  let ok_200 = b"HTTP/1.1 200 Connection Established\r\n\r\n";
  for split in 0..=ok_200.len() {
    let (consumed, rest) = drive(ok_200, split).unwrap();
    assert_eq!(consumed, ok_200.len());
    assert!(rest.is_empty());
  }
  assert_eq!(drive_byte_by_byte(ok_200).unwrap(), (ok_200.len(), vec![]));

  // 2. 200 with Content-Length: ignored per RFC 9110 §9.3.6; trailing bytes are tunnel data.
  let ok_cl = b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\n\r\n";
  for split in 0..=ok_cl.len() {
    let (consumed, rest) = drive(ok_cl, split).unwrap();
    assert_eq!(consumed, ok_cl.len());
    assert!(rest.is_empty());
  }
  assert_eq!(drive_byte_by_byte(ok_cl).unwrap(), (ok_cl.len(), vec![]));

  // 3. 204 No Content (any 2xx opens the tunnel).
  let ok_204 = b"HTTP/1.1 204 No Content\r\n\r\n";
  for split in 0..=ok_204.len() {
    let (consumed, rest) = drive(ok_204, split).unwrap();
    assert_eq!(consumed, ok_204.len());
    assert!(rest.is_empty());
  }
  assert_eq!(drive_byte_by_byte(ok_204).unwrap(), (ok_204.len(), vec![]));

  // 4. 103 Early Hints followed by 200.
  let interim_200 = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\n\r\n";
  for split in 0..=interim_200.len() {
    let (consumed, rest) = drive(interim_200, split).unwrap();
    assert_eq!(consumed, interim_200.len());
    assert!(rest.is_empty());
  }
  assert_eq!(
    drive_byte_by_byte(interim_200).unwrap(),
    (interim_200.len(), vec![])
  );

  // 5. 407 Proxy Authentication Required with two Proxy-Authenticate challenges.
  let refused_407 = b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"one\"\r\nProxy-Authenticate: Bearer realm=\"two\"\r\nContent-Length: 5\r\n\r\nhello";
  for split in 0..=refused_407.len() {
    let err = drive(refused_407, split).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ProxyRefused);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    let head = err.head().expect("407 response head");
    assert_eq!(head.status(), StatusCode::PROXY_AUTHENTICATION_REQUIRED);
    let challenges: Vec<&[u8]> = head.fields().get_all("proxy-authenticate").collect();
    assert_eq!(
      challenges,
      vec![
        b"Basic realm=\"one\"".as_slice(),
        b"Bearer realm=\"two\"".as_slice()
      ]
    );
  }
  let err = drive_byte_by_byte(refused_407).unwrap_err();
  assert_eq!(err.kind(), ErrorKind::ProxyRefused);
  assert_eq!(
    err.head().unwrap().status(),
    StatusCode::PROXY_AUTHENTICATION_REQUIRED
  );

  // 6. 302 Found -> ProxyRefused with head.
  let refused_302 = b"HTTP/1.1 302 Found\r\nLocation: http://other.example/\r\n\r\n";
  for split in 0..=refused_302.len() {
    let err = drive(refused_302, split).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::ProxyRefused);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert_eq!(err.head().unwrap().status(), StatusCode::FOUND);
  }

  // 7. 200 with bytes behind it: Open consumes only the head; bytes behind stay untouched.
  let ok_head = b"HTTP/1.1 200 OK\r\n\r\n";
  let ok_with_tail = b"HTTP/1.1 200 OK\r\n\r\nHELLO-TUNNEL";
  for split in 0..=ok_with_tail.len() {
    let (consumed, rest) = drive(ok_with_tail, split).unwrap();
    assert_eq!(consumed, ok_head.len());
    // When split is before the end of ok_head, only the second chunk's tail is in `rest`;
    // when split is after ok_head, `drive` returns on the first chunk.
    let expected_in_buf = if split >= ok_head.len() {
      &ok_with_tail[ok_head.len()..split]
    } else {
      &ok_with_tail[ok_head.len()..]
    };
    assert_eq!(rest, expected_in_buf);
  }
  assert_eq!(
    drive_byte_by_byte(ok_with_tail).unwrap(),
    (ok_head.len(), b"HELLO-TUNNEL".to_vec())
  );

  // 8. Garbage -> Protocol, Unprocessed.
  let garbage = b"NOT-HTTP garbage\r\n\r\n";
  for split in 0..=garbage.len() {
    let err = drive(garbage, split).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }
  assert_eq!(
    drive_byte_by_byte(garbage).unwrap_err().kind(),
    ErrorKind::Protocol
  );

  // 9. 16 interim heads + 200 succeeds; 17 interim heads -> Protocol, Unprocessed.
  let one_interim = b"HTTP/1.1 103 Early Hints\r\n\r\n";
  let mut sixteen_ok = Vec::new();
  for _ in 0..16 {
    sixteen_ok.extend_from_slice(one_interim);
  }
  sixteen_ok.extend_from_slice(ok_head);
  assert_eq!(
    drive_byte_by_byte(&sixteen_ok).unwrap(),
    (sixteen_ok.len(), vec![])
  );

  let mut seventeen = Vec::new();
  for _ in 0..17 {
    seventeen.extend_from_slice(one_interim);
  }
  seventeen.extend_from_slice(ok_head);
  for split in [0, 1, 28, 28 * 16, 28 * 17, seventeen.len()] {
    let err = drive(&seventeen, split).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Protocol);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }
  assert_eq!(
    drive_byte_by_byte(&seventeen).unwrap_err().kind(),
    ErrorKind::Protocol
  );

  // 10. A head above 16 KiB -> Refused(Head), Unprocessed.
  let mut too_large = b"HTTP/1.1 200 OK\r\nX-Pad: ".to_vec();
  too_large.resize(16 * 1024 + 32, b'a');
  too_large.extend_from_slice(b"\r\n\r\n");
  for split in [0, 100, 16 * 1024 - 1, 16 * 1024, too_large.len()] {
    let err = drive(&too_large, split).unwrap_err();
    assert_eq!(err.kind(), ErrorKind::Refused(Limit::Head));
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }

  // 11. End of stream at every byte before the final head finishes -> Closed, Unprocessed.
  for cut in 0..ok_200.len() {
    let prefix = &ok_200[..cut];
    let err = drive(prefix, cut / 2).unwrap_err();
    assert_eq!(
      err.kind(),
      ErrorKind::Closed,
      "expected Closed for prefix len {cut}"
    );
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }
  for cut in 0..interim_200.len() {
    let prefix = &interim_200[..cut];
    let err = drive_byte_by_byte(prefix).unwrap_err();
    assert_eq!(
      err.kind(),
      ErrorKind::Closed,
      "expected Closed after partial interim+200 len {cut}"
    );
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
  }
}

#[test]
fn the_route() {
  let proxied = |opts: &ProxyOptions, uri: &str| -> bool {
    let origin = Origin::parse(uri).unwrap();
    opts.route(&origin).is_some()
  };

  // Scheme and default port rules.
  let schemeless = ProxyOptions::new("proxy.example").unwrap();
  let o = Origin::parse("https://a.example").unwrap();
  let r = schemeless.route(&o).unwrap();
  assert_eq!(r.host(), "proxy.example");
  assert_eq!(r.port(), 80);

  let with_port = ProxyOptions::new("PROXY.EXAMPLE:8080/").unwrap();
  let r = with_port.route(&o).unwrap();
  assert_eq!(r.host(), "proxy.example");
  assert_eq!(r.port(), 8080);

  let upper_http = ProxyOptions::new("HTTP://[::1]:3128").unwrap();
  let r = upper_http.route(&o).unwrap();
  assert_eq!(r.host(), "::1");
  assert_eq!(r.port(), 3128);

  // Non-http schemes and invalid proxy URIs are refused with OptionsError naming only the option.
  for bad in [
    "",
    "https://proxy.example:8443",
    "socks5://proxy.example:1080",
    "socks5h://proxy.example:1080",
    "ftp://proxy.example:21",
    "http://proxy.example:0",
    "http://proxy.example:8080/extra",
    "http://proxy.example:8080?q=1",
    "http://proxy.example:8080#frag",
    "http://",
  ] {
    let err = ProxyOptions::new(bad).unwrap_err();
    assert_eq!(err.option(), "proxy", "bad proxy uri {bad:?}");
  }

  // Row 1: `*` -> everything direct.
  let opts = ProxyOptions::new("http://p:8080")
    .unwrap()
    .with_no_proxy("*")
    .unwrap();
  assert!(!proxied(&opts, "http://example.com"));
  assert!(!proxied(&opts, "https://10.1.2.3:8443"));
  assert!(!proxied(&opts, "https://[::1]:443"));

  // Row 2: `example.com`, `.example.com`, `*.example.com` (upper case & trailing dots too).
  for rule in [
    "example.com",
    ".example.com",
    "*.example.com",
    "EXAMPLE.COM",
    ".EXAMPLE.COM.",
    "*.Example.Com.",
  ] {
    let opts = ProxyOptions::new("http://p:8080")
      .unwrap()
      .with_no_proxy(rule)
      .unwrap();
    assert!(!proxied(&opts, "https://example.com"), "rule={rule}");
    assert!(!proxied(&opts, "https://EXAMPLE.COM"), "rule={rule}");
    assert!(!proxied(&opts, "https://example.com."), "rule={rule}");
    assert!(!proxied(&opts, "https://a.example.com"), "rule={rule}");
    assert!(!proxied(&opts, "https://a.b.example.com."), "rule={rule}");
    assert!(
      proxied(&opts, "https://badexample.com"),
      "badexample.com must stay proxied for rule={rule}"
    );
    assert!(
      proxied(&opts, "https://example.com.other.org"),
      "rule={rule}"
    );
  }

  // Row 3: `10.1.2.3`, `[::1]`, `::1` — only origins written as addresses.
  let opts = ProxyOptions::new("http://p:8080")
    .unwrap()
    .with_no_proxy("10.1.2.3, [::1] ::2")
    .unwrap();
  assert!(!proxied(&opts, "http://10.1.2.3"));
  assert!(!proxied(&opts, "https://10.1.2.3:8443"));
  assert!(proxied(&opts, "http://10.1.2.4"));
  assert!(!proxied(&opts, "http://[::1]"));
  assert!(!proxied(&opts, "https://[0:0:0:0:0:0:0:1]:443"));
  assert!(!proxied(&opts, "http://[::2]"));
  assert!(proxied(&opts, "http://[::3]"));
  assert!(proxied(&opts, "http://localhost"));

  // Row 4: `10.0.0.0/8`, `fd00::/8`.
  let opts = ProxyOptions::new("http://p:8080")
    .unwrap()
    .with_no_proxy("10.0.0.0/8, fd00::/8")
    .unwrap();
  assert!(!proxied(&opts, "http://10.0.0.1"));
  assert!(!proxied(&opts, "https://10.255.255.254:8443"));
  assert!(proxied(&opts, "http://11.0.0.1"));
  assert!(!proxied(&opts, "http://[fd00::1]"));
  assert!(!proxied(&opts, "https://[fdff::abcd]:443"));
  assert!(proxied(&opts, "http://[fe00::1]"));
  assert!(proxied(&opts, "http://ten.example.com"));

  // Row 5: `example.com:8443`, `[::1]:80` — only that port.
  let opts = ProxyOptions::new("http://p:8080")
    .unwrap()
    .with_no_proxy("example.com:8443, [::1]:80")
    .unwrap();
  assert!(!proxied(&opts, "https://example.com:8443"));
  assert!(!proxied(&opts, "https://sub.example.com:8443"));
  assert!(proxied(&opts, "https://example.com"));
  assert!(proxied(&opts, "https://example.com:443"));
  assert!(!proxied(&opts, "http://[::1]"));
  assert!(!proxied(&opts, "http://[::1]:80"));
  assert!(proxied(&opts, "http://[::1]:81"));

  // `with_no_proxy` appends to existing rules.
  let opts = ProxyOptions::new("http://p:8080")
    .unwrap()
    .with_no_proxy("a.example")
    .unwrap()
    .with_no_proxy("b.example")
    .unwrap();
  assert!(!proxied(&opts, "http://a.example"));
  assert!(!proxied(&opts, "http://b.example"));
  assert!(proxied(&opts, "http://c.example"));

  // Invalid entries are never skipped and report their 1-based position in the list.
  let bad_lists = [
    ("example.com, 10.0.0.0/33, other.com", "2"),
    ("example.com, ok.org, fd00::/129", "3"),
    ("10.1.2.999", "1"),
    ("example.com, *example.com", "2"),
    ("example.com, ..example.com", "2"),
    ("example.com, example.com:0", "2"),
    ("example.com, example.com:notaport", "2"),
    ("example.com, [::1]:99999", "2"),
    ("example.com, http://foo.com", "2"),
    ("example.com, *.", "2"),
  ];
  for (list, expected_pos) in bad_lists {
    let err = ProxyOptions::new("http://p:8080")
      .unwrap()
      .with_no_proxy(list)
      .unwrap_err();
    assert_eq!(err.option(), "no_proxy", "list={list:?}");
    let source = std::error::Error::source(&err).expect("position source");
    assert!(
      source.to_string().contains(expected_pos),
      "expected position {expected_pos} for {list:?}, got {source}"
    );
  }
}

#[test]
fn from_env_by_a_lookup() {
  let lookup_map = |pairs: &[(&str, &str)]| {
    let map: HashMap<String, String> = pairs
      .iter()
      .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
      .collect();
    move |name: &str| map.get(name).cloned()
  };

  let http_origin = Origin::parse("http://origin.example").unwrap();
  let https_origin = Origin::parse("https://origin.example").unwrap();

  // Nothing set -> Ok(None).
  assert!(
    ProxyOptions::from_lookup(lookup_map(&[]))
      .unwrap()
      .is_none()
  );

  // Empty values only -> Ok(None).
  assert!(
    ProxyOptions::from_lookup(lookup_map(&[
      ("HTTP_PROXY", ""),
      ("http_proxy", ""),
      ("HTTPS_PROXY", ""),
      ("https_proxy", ""),
      ("ALL_PROXY", ""),
      ("all_proxy", ""),
      ("NO_PROXY", ""),
    ]))
    .unwrap()
    .is_none()
  );

  // Each name alone.
  for var in ["HTTP_PROXY", "http_proxy"] {
    let opts = ProxyOptions::from_lookup(lookup_map(&[(var, "http://p1:8080")]))
      .unwrap()
      .unwrap();
    assert_eq!(opts.route(&http_origin).unwrap().host(), "p1");
    assert!(opts.route(&https_origin).is_none());
  }
  for var in ["HTTPS_PROXY", "https_proxy"] {
    let opts = ProxyOptions::from_lookup(lookup_map(&[(var, "http://p2:8080")]))
      .unwrap()
      .unwrap();
    assert!(opts.route(&http_origin).is_none());
    assert_eq!(opts.route(&https_origin).unwrap().host(), "p2");
  }
  for var in ["ALL_PROXY", "all_proxy"] {
    let opts = ProxyOptions::from_lookup(lookup_map(&[(var, "http://p3:8080")]))
      .unwrap()
      .unwrap();
    assert_eq!(opts.route(&http_origin).unwrap().host(), "p3");
    assert_eq!(opts.route(&https_origin).unwrap().host(), "p3");
  }

  // Precedence when all are set together: uppercase beats lowercase beats ALL_PROXY beats all_proxy.
  let opts = ProxyOptions::from_lookup(lookup_map(&[
    ("HTTP_PROXY", "http://upper-http:8080"),
    ("http_proxy", "http://lower-http:8080"),
    ("HTTPS_PROXY", "http://upper-https:8080"),
    ("https_proxy", "http://lower-https:8080"),
    ("ALL_PROXY", "http://upper-all:8080"),
    ("all_proxy", "http://lower-all:8080"),
    ("NO_PROXY", "skip.example"),
    ("no_proxy", "ignored.example"),
  ]))
  .unwrap()
  .unwrap();
  assert_eq!(opts.route(&http_origin).unwrap().host(), "upper-http");
  assert_eq!(opts.route(&https_origin).unwrap().host(), "upper-https");
  assert!(
    opts
      .route(&Origin::parse("http://skip.example").unwrap())
      .is_none()
  );
  assert!(
    opts
      .route(&Origin::parse("http://ignored.example").unwrap())
      .is_some()
  );

  // Empty uppercase falls back to lowercase, and empty lower falls back to ALL_PROXY / all_proxy.
  let opts = ProxyOptions::from_lookup(lookup_map(&[
    ("HTTP_PROXY", ""),
    ("http_proxy", "http://lower-http:8080"),
    ("HTTPS_PROXY", ""),
    ("https_proxy", ""),
    ("ALL_PROXY", ""),
    ("all_proxy", "http://lower-all:8080"),
    ("NO_PROXY", ""),
    ("no_proxy", "lower-skip.example"),
  ]))
  .unwrap()
  .unwrap();
  assert_eq!(opts.route(&http_origin).unwrap().host(), "lower-http");
  assert_eq!(opts.route(&https_origin).unwrap().host(), "lower-all");
  assert!(
    opts
      .route(&Origin::parse("https://lower-skip.example").unwrap())
      .is_none()
  );

  // CGI rule: REQUEST_METHOD + HTTP_PROXY is an OptionsError.
  let err = ProxyOptions::from_lookup(lookup_map(&[
    ("REQUEST_METHOD", "GET"),
    ("HTTP_PROXY", "http://evil:8080"),
  ]))
  .unwrap_err();
  assert_eq!(err.option(), "HTTP_PROXY");

  // CGI rule with HTTPS_PROXY alone is allowed.
  let opts = ProxyOptions::from_lookup(lookup_map(&[
    ("REQUEST_METHOD", "GET"),
    ("HTTPS_PROXY", "http://corp:8080"),
  ]))
  .unwrap()
  .unwrap();
  assert!(opts.route(&http_origin).is_none());
  assert_eq!(opts.route(&https_origin).unwrap().host(), "corp");

  // Unsupported scheme (`socks5://`) is an OptionsError, never silently skipped.
  let err =
    ProxyOptions::from_lookup(lookup_map(&[("ALL_PROXY", "socks5://127.0.0.1:1080")])).unwrap_err();
  assert_eq!(err.option(), "ALL_PROXY");
}

#[test]
fn with_authorization_replaces_credentials_validates_rfc9110_and_redacts_debug() {
  let http_origin = Origin::parse("http://origin.example").unwrap();
  let https_origin = Origin::parse("https://origin.example").unwrap();

  // 1. Shared endpoint (`ProxyOptions::new`): replaces URI Basic credentials for both http & https.
  let shared = ProxyOptions::new("http://alice:uri-secret@proxy-host.internal:8080")
    .unwrap()
    .with_authorization("Bearer custom-auth-secret")
    .unwrap();
  assert_eq!(
    shared.route(&http_origin).unwrap().authorization(),
    Some(b"Bearer custom-auth-secret".as_slice())
  );
  assert_eq!(
    shared.route(&https_origin).unwrap().authorization(),
    Some(b"Bearer custom-auth-secret".as_slice())
  );

  // `ProxyOptions::Debug` prints only presence booleans and rule counts, never credentials or host.
  for rendered in [format!("{shared:?}"), format!("{shared:#?}")] {
    assert!(rendered.contains("has_http_proxy: true"), "{rendered}");
    assert!(rendered.contains("has_https_proxy: true"), "{rendered}");
    assert!(
      rendered.contains("has_http_authorization: true"),
      "{rendered}"
    );
    assert!(
      rendered.contains("has_https_authorization: true"),
      "{rendered}"
    );
    for secret in ["alice", "uri-secret", "custom-auth-secret", "proxy-host"] {
      assert!(
        !rendered.contains(secret),
        "ProxyOptions::Debug leaked {secret:?}: {rendered}"
      );
    }
  }

  // 2. Separate endpoints (`from_lookup`): updates both distinct endpoints, plus single-scheme cases.
  let lookup = |pairs: &[(&str, &str)]| {
    let map: HashMap<String, String> = pairs
      .iter()
      .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
      .collect();
    move |name: &str| map.get(name).cloned()
  };

  let distinct = ProxyOptions::from_lookup(lookup(&[
    ("HTTP_PROXY", "http://u1:p1@p-http.internal:8080"),
    ("HTTPS_PROXY", "http://u2:p2@p-https.internal:8443"),
  ]))
  .unwrap()
  .unwrap()
  .with_authorization("Basic\tabc def")
  .unwrap();
  assert_eq!(
    distinct.route(&http_origin).unwrap().authorization(),
    Some(b"Basic\tabc def".as_slice())
  );
  assert_eq!(
    distinct.route(&https_origin).unwrap().authorization(),
    Some(b"Basic\tabc def".as_slice())
  );

  let http_only = ProxyOptions::from_lookup(lookup(&[("HTTP_PROXY", "http://p1:8080")]))
    .unwrap()
    .unwrap()
    .with_authorization(b"Bearer \x80")
    .unwrap();
  assert_eq!(
    http_only.route(&http_origin).unwrap().authorization(),
    Some(b"Bearer \x80".as_slice())
  );
  assert!(http_only.route(&https_origin).is_none());

  let https_only = ProxyOptions::from_lookup(lookup(&[("HTTPS_PROXY", "http://p2:8080")]))
    .unwrap()
    .unwrap()
    .with_authorization("Token xyz")
    .unwrap();
  assert!(https_only.route(&http_origin).is_none());
  assert_eq!(
    https_only.route(&https_origin).unwrap().authorization(),
    Some(b"Token xyz".as_slice())
  );

  // 3. RFC 9110 §5.5 validation: empty, leading/trailing SP/HTAB, CR, LF, NUL, CTL, DEL are refused.
  let base = ProxyOptions::new("http://p:8080").unwrap();
  for bad in [
    b"".as_slice(),
    b" Bearer secret",
    b"\tBearer secret",
    b"Bearer secret ",
    b"Bearer secret\t",
    b"Bearer secret\r\nX-Injected: 1",
    b"Bearer secret\r",
    b"Bearer secret\n",
    b"Bearer secret\0",
    b"Bearer secret\x1F",
    b"Bearer secret\x7F",
  ] {
    let err = base.clone().with_authorization(bad).unwrap_err();
    assert_eq!(
      err.option(),
      "authorization",
      "expected refusal for {bad:?}"
    );
    let disp = err.to_string();
    let dbg = format!("{err:?} {err:#?}");
    assert!(!disp.contains("secret") && !dbg.contains("secret"));
    assert!(!disp.contains("Injected") && !dbg.contains("Injected"));
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn forward_debug_redacts_authorization_and_into_parts_preserves_it() {
  use super::Forward;
  use crate::NetStream;
  use agnostic_net::{TcpListener as _, TcpStream as _};
  use fulmar_proto::{Bytes, ConnectInfo};
  use std::net::{Ipv4Addr, SocketAddr};

  type TokioNet = agnostic_net::tokio::Net;

  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
  let addr = listener.local_addr().unwrap();
  let accept = tokio::spawn(async move { listener.accept().await.unwrap() });

  let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
    .await
    .unwrap();
  let (_srv, _) = accept.await.unwrap();
  let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
  let auth = Bytes::copy_from_slice(b"Bearer async-forward-secret");
  let forward = Forward::<TokioNet>::new(stream, Some(auth.clone()));

  for rendered in [format!("{forward:?}"), format!("{forward:#?}")] {
    assert!(rendered.contains("has_authorization: true"), "{rendered}");
    assert!(
      !rendered.contains("async-forward-secret"),
      "Forward::Debug leaked secret: {rendered}"
    );
  }

  let (_stream, got_auth) = forward.into_parts();
  assert_eq!(got_auth, Some(auth));
}
