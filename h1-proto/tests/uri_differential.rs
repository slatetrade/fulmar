//! Differential suite: an absolute-form split and a CONNECT port check written
//! out here by hand, against `http_semantics::uri` (`uri-proto`) and against
//! `h1-proto`'s public request-line and tunnel APIs.
//!
//! Covers:
//! - `http-semantics` request-target corpus;
//! - `h1-proto`'s own absolute-form and CONNECT vectors;
//! - generated edge cases (scheme, authority, path, query, fragment, empty port,
//!   leading-zero port, non-digit port, userinfo, IPv4, IPv6, IPvFuture,
//!   reg-name, uppercase, control bytes, non-ASCII).

use h1_proto::{
  Client, Connection, Error, General, H1Error, Item, Server, ServerTunnelRequest, StartLine,
  Target, Tunnel,
};
use http_semantics::uri::{Authority, Uri, validate};

// ── The oracle: the same rules, without `uri-proto` ───────────────────────────

fn oracle_split_scheme(target: &str) -> Option<(&str, &str)> {
  let (scheme, after_scheme) = target.split_once("://")?;
  if scheme.contains('/') {
    return None;
  }
  Some((scheme, after_scheme))
}

fn oracle_split_authority(after_scheme: &str) -> Option<(&str, &str)> {
  let end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
  after_scheme.split_at_checked(end)
}

fn oracle_split_absolute(uri: &str) -> Option<(&str, &str, &str)> {
  let (scheme, after_scheme) = oracle_split_scheme(uri)?;
  let (authority, rest) = oracle_split_authority(after_scheme)?;
  Some((scheme, authority, rest))
}

fn oracle_parse_target(target: &str) -> Result<Target<'_>, ()> {
  if target.is_empty() {
    return Err(());
  }
  if target == "*" {
    return Ok(Target::Asterisk);
  }
  if target.starts_with('/') {
    return if validate::origin_form(target).is_ok() {
      Ok(Target::Origin {
        path_and_query: target,
      })
    } else {
      Err(())
    };
  }
  if let Some((scheme, after_scheme)) = oracle_split_scheme(target) {
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
      return Err(());
    }
    let (authority, rest) = oracle_split_authority(after_scheme).ok_or(())?;
    if validate::host_port(authority).is_err() {
      return Err(());
    }
    let valid_rest = match rest.strip_prefix('?') {
      Some(query) => validate::query(query).is_ok(),
      None => rest.is_empty() || validate::origin_form(rest).is_ok(),
    };
    return if valid_rest {
      Ok(Target::Absolute { uri: target })
    } else {
      Err(())
    };
  }
  if validate::host_port(target).is_ok() {
    Ok(Target::Authority { host_port: target })
  } else {
    Err(())
  }
}

fn oracle_port_number(port: &str) -> Option<u16> {
  if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  port.parse::<u16>().ok().filter(|&port| port != 0)
}

fn oracle_states_a_port(host_port: &str) -> bool {
  let tail = match host_port.strip_prefix('[') {
    Some(literal) => match literal.split_once(']') {
      Some((_address, tail)) => tail,
      None => return false,
    },
    None => host_port,
  };
  match tail.rsplit_once(':') {
    Some((_host, port)) => oracle_port_number(port).is_some(),
    None => false,
  }
}

// ── Direct uri-proto paths under comparison ───────────────────────────────────

fn uri_proto_parse_target(target: &str) -> Result<Target<'_>, ()> {
  if target.is_empty() {
    return Err(());
  }
  if target == "*" {
    return Ok(Target::Asterisk);
  }
  if target.as_bytes().first() == Some(&b'/') {
    return if validate::origin_form(target).is_ok() {
      Ok(Target::Origin {
        path_and_query: target,
      })
    } else {
      Err(())
    };
  }
  if let Ok(parsed) = Uri::parse(target)
    && let Some(auth) = parsed.authority()
  {
    if !parsed.scheme_is("http") && !parsed.scheme_is("https") {
      return Err(());
    }
    if auth.userinfo().is_some() || auth.host_str().is_empty() {
      return Err(());
    }
    if parsed.fragment().is_some() {
      return Err(());
    }
    return Ok(Target::Absolute { uri: target });
  }
  if validate::host_port(target).is_ok() {
    Ok(Target::Authority { host_port: target })
  } else {
    Err(())
  }
}

fn uri_proto_states_a_port(host_port: &str) -> bool {
  validate::host_port(host_port).is_ok()
    && Authority::parse(host_port)
      .ok()
      .and_then(|auth| auth.port().ok().flatten())
      .is_some_and(|port| port != 0)
}

fn uri_proto_split_absolute(uri: &str) -> Option<(&str, &str, &str)> {
  let parsed = Uri::parse(uri).ok()?;
  let auth = parsed.authority()?;
  let scheme = parsed.scheme();
  let authority = auth.as_str();
  let rest_start = scheme
    .len()
    .saturating_add(3)
    .saturating_add(authority.len());
  let rest = uri.get(rest_start..)?;
  Some((scheme, authority, rest))
}

// ── Public h1-proto drivers ───────────────────────────────────────────────────

fn h1_parse_target_via_connection(target: &str) -> Result<Target<'_>, ()> {
  use h1_proto::H1Error;

  // Targets containing SP or CR/LF are framing-delimited before `parse_target`,
  // so this helper only drives single-line target tokens through `Connection`.
  let drive = |method: &str| -> Result<Target<'_>, H1Error> {
    let line = format!("{method} {target} HTTP/1.1\r\nHost: h\r\n\r\n");
    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(line.as_bytes());
    match items.next() {
      Ok(Some(Item::Head {
        line: StartLine::Request(req),
        ..
      })) => match req.target {
        Target::Origin { path_and_query } if path_and_query == target => Ok(Target::Origin {
          path_and_query: target,
        }),
        Target::Absolute { uri } if uri == target => Ok(Target::Absolute { uri: target }),
        Target::Authority { host_port } if host_port == target => {
          Ok(Target::Authority { host_port: target })
        }
        Target::Asterisk if target == "*" => Ok(Target::Asterisk),
        other => panic!("target text mutated for {target:?}: {other:?}"),
      },
      Err(Error::Protocol(err)) => Err(err),
      other => panic!("unexpected connection outcome for {method} {target:?}: {other:?}"),
    }
  };

  if target == "*" {
    return drive("OPTIONS").map_err(|_| ());
  }
  match drive("GET") {
    Ok(t) => Ok(t),
    Err(_) => match drive("CONNECT") {
      // In General mode, `CONNECT` fails `validate_request` with `Malformed`
      // unless `parse_target` accepted `Target::Authority` — in which case
      // `parse_request_head` rejects it later with `H1Error::Framing`.
      Err(H1Error::Framing(_)) => Ok(Target::Authority { host_port: target }),
      _ => Err(()),
    },
  }
}

fn h1_connect_accepts(host_port: &str) -> bool {
  let req = format!("CONNECT {host_port} HTTP/1.1\r\nHost: h\r\n\r\n");
  let mut server = Connection::<Server, Tunnel>::new();
  let server_ok = matches!(
    server.handle_request(req.as_bytes()),
    Ok(ServerTunnelRequest::Connect { .. })
  );

  let mut out = [0u8; 512];
  let mut client = Connection::<Client, Tunnel>::new();
  let headers: &[(&str, &[u8])] = &[("Host", b"h")];
  let client_ok = client.open_connect(host_port, headers, &mut out).is_ok();

  assert_eq!(
    server_ok, client_ok,
    "client/server CONNECT mismatch on {host_port:?}: server={server_ok}, client={client_ok}"
  );
  server_ok
}

fn build_corpus() -> Vec<String> {
  let mut cases: Vec<String> = vec![
    // http-semantics request-target corpus
    "/chat?x=1",
    "/sp ace",
    "/a?b",
    "a?b",
    "/?",
    "/a:b@c;d=e",
    "/v1/orders?client_order_id=bot%3Aord-1&instrument=BTC%2FUSDC",
    "/a#b",
    "/a?b#c",
    "/%4",
    "/a?%ZZ",
    "example.com:443",
    "[::1]:8080",
    "bad host",
    "ex%41mple.com",
    "ex%4z.com",
    "ex%4",
    "ex%4a%4A.com",
    "ex%41mple.com:443",
    "ex%zz.com",
    "ex%aa.com",
    "ex%",
    "ex%4:443",
    "ex%41:443",
    "[v1.fe80::a]",
    "[v1.a]:80",
    "[v1.%41]",
    "[::1]:%38%30",
    "[::1/p",
    "[::1]x",
    "h:",
    "h:8a",
    "user@host",
    ":80",
    // h1-proto ACCEPTED_ABSOLUTE_URIS and unit vectors
    "http://example.com/p?q",
    "http://example.com/",
    "http://example.com/chat",
    "http://example.com/r",
    "http://h/a%41?q=%41",
    "http://h?q=%41",
    "http://ex%41mple.com/a",
    "http://[2001:db8::1]/x",
    "http://www.example.org/pub/WWW/TheProject.html",
    "http://www.example.org:8001",
    "http://h",
    "http://h?q",
    "http://h/p?q",
    "http://h:8080/p",
    "http://[::1]:8080/p",
    "HTTP://h/p",
    "https://h/",
    "HTTPS://H/",
    "http://h/p://x",
    "http://h?q=/x",
    // Edge cases: empty, asterisk, scheme variants, authority, path, query, fragment
    "",
    "*",
    "/*",
    "/*?",
    "/",
    "//",
    "//example.com/p",
    "http://",
    "http:///",
    "http://:80/",
    "http://user@h/p",
    "http://@h/p",
    "http://u:p@h/p",
    "http://h:/",
    "http://h:",
    "http://h:0/",
    "http://h:00080/",
    "http://h:65535/",
    "http://h:65536/",
    "http://h:99999999999999999999/",
    "http://h:+80/",
    "http://h:8a/",
    "http://h:%38%30/",
    "http://h:80:90/",
    "http://h::80/",
    "http://1.2.3.4/",
    "http://01.2.3.4/",
    "http://256.1.1.1/",
    "http://[::ffff:192.0.2.128]/",
    "http://[v1.a]/x",
    "http://[V1.x]/",
    "http://[fe80::1%25eth0]/",
    "http://[::1]x/p",
    "http://h?",
    "http://h?#",
    "http://h/#",
    "http://h#",
    "http://h/p#f",
    "http://h?q#f",
    "http://h/a%zz",
    "http://h/a%4",
    "http://h?q=%zz",
    "http://h?q=%4",
    "http://ex%4z.com/a",
    "http://ex%4/a",
    "http://h/\x7f",
    "http://h/caf\u{00e9}",
    "http://b\u{00fc}cher.de/",
    "http://h/a\\b",
    "ftp://h/p",
    "ws://h/p",
    "wss://h/p",
    "1http://h/p",
    "ht%74p://h/p",
    "http+s://h/p",
    "http:/p",
    "http:p",
    "http:",
    "http:80",
    "https:443",
    "localhost:8080",
    "a/b://c",
    "://h",
    "://",
    "a://b",
    "a:b://h",
    "h:80://x",
    "a?b://c",
    "a#b://c",
    // CONNECT authority-form cases
    "example.com",
    "example.com:",
    "example.com:0",
    "example.com:00000",
    "example.com:1",
    "example.com:80",
    "example.com:00080",
    "example.com:65535",
    "example.com:65536",
    "example.com:99999",
    "example.com:184467440737095516160",
    "[::1]",
    "[::1]:",
    "[::1]:0",
    "[::1]:443",
    "[::1]:65535",
    "[::1]:65536",
    "[v1.a]:443",
    "[v1.%41]:443",
    "bad host:443",
    "user@host:443",
    ":443",
    "[::1]x:443",
    "ex%41mple.com:443",
    "ex%4z.com:443",
    "1.2.3.4:80",
    "01.2.3.4:80",
  ]
  .into_iter()
  .map(String::from)
  .collect();

  let mut generated = Vec::new();

  // Generated combinations of scheme / authority / path / query / fragment.
  let schemes = ["http", "https", "HTTP", "HTTPS", "ftp", "1http"];
  let auths = [
    "h",
    "H",
    "1.2.3.4",
    "01.2.3.4",
    "[::1]",
    "[v1.a]",
    "h:",
    "h:0",
    "h:080",
    "h:65535",
    "h:65536",
    "h:8a",
    "ex%41mple.com",
    "ex%4z.com",
    "u@h",
    ":80",
    "",
  ];
  let rests = [
    "", "/", "/p", "/p?q", "?q", "?", "/#", "?#", "/p#f", "/a\x7f",
  ];
  for s in schemes {
    for a in auths {
      for r in rests {
        generated.push(format!("{s}://{a}{r}"));
      }
    }
  }

  // Generated 4-char combinations over a dense URI delimiter alphabet.
  let alph = b"h:/?#@%[]1";
  for &b0 in alph {
    for &b1 in alph {
      for &b2 in alph {
        for &b3 in alph {
          let buf = [b0, b1, b2, b3];
          if let Ok(s) = core::str::from_utf8(&buf) {
            generated.push(s.to_owned());
          }
        }
      }
    }
  }

  // Miri takes more than a quarter of an hour for all of them. 61 is prime to the
  // alphabet's length, so every byte still comes up in every place.
  let step = if cfg!(miri) { 61 } else { 1 };
  cases.extend(generated.into_iter().step_by(step));
  cases
}

#[test]
fn differential_request_target_and_connect_port_parity() {
  let corpus = build_corpus();
  for case in &corpus {
    let oracle = oracle_parse_target(case);
    let uri_proto = uri_proto_parse_target(case);
    assert_eq!(
      oracle, uri_proto,
      "oracle vs uri-proto target mismatch on {case:?}"
    );

    if !case.contains([' ', '\r', '\n']) {
      let actual = h1_parse_target_via_connection(case);
      assert_eq!(
        oracle, actual,
        "oracle vs h1-proto connection mismatch on {case:?}"
      );
    }

    if let Ok(Target::Absolute { uri }) = oracle {
      let oracle_parts = oracle_split_absolute(uri);
      let uri_proto_parts = uri_proto_split_absolute(uri);
      assert_eq!(
        oracle_parts, uri_proto_parts,
        "oracle vs uri-proto split_absolute mismatch on {uri:?}"
      );
      let target = Target::Absolute { uri };
      let actual_parts = match (target.scheme(), target.authority(), target.path_and_query()) {
        (Some(s), Some(a), Some(pq)) => Some((s, a, pq)),
        _ => None,
      };
      assert_eq!(
        oracle_parts, actual_parts,
        "oracle vs Target accessors mismatch on {uri:?}"
      );
    }

    // CONNECT authority-form port parity:
    // On valid host_port inputs (and on all non-empty whitespace-free inputs
    // in `handle_request` / `open_connect`), verify accept/reject parity.
    if !case.contains([' ', '\r', '\n']) {
      let uri_port_ok = uri_proto_states_a_port(case);
      let h1_port_ok = h1_connect_accepts(case);
      assert_eq!(
        uri_port_ok, h1_port_ok,
        "uri-proto vs h1-proto CONNECT mismatch on {case:?}"
      );

      let oracle_valid_authority_and_port =
        validate::host_port(case).is_ok() && oracle_states_a_port(case);
      assert_eq!(
        oracle_valid_authority_and_port, h1_port_ok,
        "oracle vs h1-proto CONNECT mismatch on {case:?}"
      );
    }
  }
}

#[test]
fn open_connect_splits_invalid_authority_and_missing_port_diagnostics() {
  let headers: &[(&str, &[u8])] = &[("Host", b"h")];
  let mut out = [0u8; 256];
  // Authorities that `validate::host_port` refuses return `Malformed`, with a port
  // or without one, before a header is checked or a byte is encoded.
  for bad_authority in [
    "bad host:443",
    "user@host:443",
    ":443",
    "[::1]x:443",
    "ex%4z.com:443",
    "[v1.%41]:80",
    "http://www.example.org:8001",
    "example.com:8a",
    "bad host",
    "",
  ] {
    let mut client = Connection::<Client, Tunnel>::new();
    let res = client.open_connect(bad_authority, headers, &mut []);
    assert!(
      matches!(res, Err(Error::Protocol(H1Error::Malformed(_)))),
      "expected Protocol(Malformed) for invalid CONNECT authority {bad_authority:?}, got {res:?}"
    );
    assert!(
      client
        .open_connect("example.com:443", headers, &mut out)
        .is_ok(),
      "refused open for {bad_authority:?} spent or latched the handshake"
    );
  }

  // Valid authorities without a valid 1..=65535 port return `CONNECT_NEEDS_A_PORT`.
  for missing_or_bad_port in [
    "example.com",
    "example.com:",
    "[::1]",
    "[::1]:",
    "example.com:0",
    "example.com:00000",
    "[::1]:0",
    "example.com:65536",
    "example.com:99999",
    "example.com:184467440737095516160",
    "[::1]:65536",
  ] {
    let mut client = Connection::<Client, Tunnel>::new();
    let res = client.open_connect(missing_or_bad_port, headers, &mut out);
    assert_eq!(
      res,
      Err(Error::InvalidState(
        "a CONNECT target states host and a port in 1-65535"
      )),
      "expected CONNECT_NEEDS_A_PORT for {missing_or_bad_port:?}, got {res:?}"
    );
    assert!(
      client
        .open_connect("example.com:443", headers, &mut out)
        .is_ok(),
      "refused open for {missing_or_bad_port:?} spent the handshake"
    );
  }
}
