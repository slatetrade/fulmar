//! HTTP/1.1 anomaly corpus for the parser discrepancies behind request smuggling
//! and response splitting: line termination, start lines, field lines, message
//! framing, `Host`, chunked bodies and pipelining (RFC 9110, RFC 9112).
//!
//! Each head goes both ways in, through `Connection` and through
//! `parse_request_head_into` or `parse_response_head_into`, which must give the
//! same verdict, the same error and the same fields. What `Connection` accepts,
//! `httparse` must accept too, as a tripwire for leniency.

use h1_proto::{
  BodyPlan, Client, Connection, Error, General, HeaderSlots, Item, MAX_HEADERS, ParseOptions,
  ParsedChunk, ResponseContext, Server, StartLine, SuggestedStatus, Target, Version, parse_chunk,
  parse_chunk_size, parse_chunk_trailers_into,
};

mod both_paths;

use both_paths::{parse_request_head_into, parse_response_head_into};

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
enum Expected {
  Accept,
  Partial,
  Reject(SuggestedStatus),
}

struct ReqVector {
  name: &'static str,
  wire: &'static [u8],
  expected: Expected,
}

struct RespVector {
  name: &'static str,
  wire: &'static [u8],
  expected: Expected,
  ctx: ResponseContext,
}

fn check_httparse_request_accepts(wire: &[u8]) -> bool {
  let mut headers = [httparse::EMPTY_HEADER; 128];
  let mut req = httparse::Request::new(&mut headers);
  matches!(req.parse(wire), Ok(httparse::Status::Complete(_)))
}

fn check_httparse_response_accepts(wire: &[u8]) -> bool {
  let mut headers = [httparse::EMPTY_HEADER; 128];
  let mut resp = httparse::Response::new(&mut headers);
  matches!(resp.parse(wire), Ok(httparse::Status::Complete(_)))
}

#[test]
fn request_conformance_and_smuggling_anomalies() {
  let vectors: &[ReqVector] = &[
    // Line termination and bare CR or LF (RFC 9112 §2.2, §11.2).
    ReqVector {
      name: "bare LF after start-line",
      wire: b"GET / HTTP/1.1\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "bare LF after header",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "bare LF terminating blank line",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\n\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "bare CR inside header value",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: foo\rbar\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "double CR before LF",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "CR NUL LF sequence",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\x00\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "lone trailing CR is partial not error",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r",
      expected: Expected::Partial,
    },
    // Request line: method, target and version (RFC 9112 §3).
    ReqVector {
      name: "valid minimal GET HTTP/1.1",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Accept,
    },
    ReqVector {
      name: "valid HTTP/1.0 without Host",
      wire: b"GET /legacy HTTP/1.0\r\n\r\n",
      expected: Expected::Accept,
    },
    ReqVector {
      name: "valid OPTIONS asterisk-form",
      wire: b"OPTIONS * HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Accept,
    },
    ReqVector {
      name: "valid absolute-form with matching Host",
      wire: b"GET http://example.com:8080/path?q=1 HTTP/1.1\r\nHost: example.com:8080\r\n\r\n",
      expected: Expected::Accept,
    },
    ReqVector {
      name: "valid IPv6 literal Host",
      wire: b"GET / HTTP/1.1\r\nHost: [2001:db8::1]:8443\r\n\r\n",
      expected: Expected::Accept,
    },
    ReqVector {
      name: "leading space before method",
      wire: b" GET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "double space between method and target",
      wire: b"GET  / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "tab separator in request-line",
      wire: b"GET\t/\tHTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "trailing space after HTTP version",
      wire: b"GET / HTTP/1.1 \r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "lowercase http version prefix",
      wire: b"GET / http/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "unsupported HTTP/2.0 version",
      wire: b"GET / HTTP/2.0\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::VersionNotSupported),
    },
    ReqVector {
      name: "unsupported HTTP/9.9 version",
      wire: b"GET / HTTP/9.9\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::VersionNotSupported),
    },
    ReqVector {
      name: "two-digit minor version HTTP/1.10",
      wire: b"GET / HTTP/1.10\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "fragment in origin-form target",
      wire: b"GET /a#frag HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "backslash in origin-form target",
      wire: b"GET /a\\b HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "invalid percent-encoding in target",
      wire: b"GET /%ZZ HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "truncated percent-encoding in target",
      wire: b"GET /abc%2 HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "non-OPTIONS method with asterisk target",
      wire: b"GET * HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "NUL byte in method",
      wire: b"G\x00ET / HTTP/1.1\r\nHost: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    // Field lines and obs-fold (RFC 9110 §5.5, RFC 9112 §5).
    ReqVector {
      name: "whitespace between start-line and first header",
      wire: b"GET / HTTP/1.1\r\n Host: example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "obs-fold continuation with space",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: one\r\n two\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "obs-fold continuation with tab",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A: one\r\n\ttwo\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "space before colon",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A : val\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "tab before colon",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-A\t: val\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "empty header name",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\n: val\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "header line without colon",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nMalformedLine\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "brackets in header name",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Bad[0]: val\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "non-ASCII byte in header name",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-\x80: val\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "NUL byte in header value",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: a\x00b\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "BEL control byte in header value",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: a\x07b\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "vertical tab in header value",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: a\x0bb\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "form feed in header value",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: a\x0cb\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "DEL byte in header value",
      wire: b"GET / HTTP/1.1\r\nHost: example.com\r\nX-Val: a\x7fb\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "valid HTAB and obs-text inside value plus empty value",
      wire: b"GET / HTTP/1.1\r\nhoSt:\texample.com\r\nX-Obs: a\tb\x80\xff \t\r\nX-Empty:\r\n\r\n",
      expected: Expected::Accept,
    },
    // Host, Content-Length and Transfer-Encoding (RFC 9112 §3.2, §6.3).
    ReqVector {
      name: "HTTP/1.1 missing Host",
      wire: b"GET / HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "HTTP/1.1 duplicate Host",
      wire: b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "Host with userinfo",
      wire: b"GET / HTTP/1.1\r\nHost: user@example.com\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "Host with non-numeric port",
      wire: b"GET / HTTP/1.1\r\nHost: example.com:abc\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "Host with double colon port",
      wire: b"GET / HTTP/1.1\r\nHost: example.com:80:80\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "Host with RFC 3986 *DIGIT port > 65535 (syntax-valid per RFC 3986 §3.2.3)",
      wire: b"GET / HTTP/1.1\r\nHost: example.com:70000\r\n\r\n",
      expected: Expected::Accept,
    },
    ReqVector {
      name: "Host with unclosed IPv6 literal",
      wire: b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "CL + TE conflict (CL first)",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "CL + TE conflict (TE first, mixed case)",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nTrAnSfEr-EnCoDiNg: chunked\r\ncOnTeNt-LeNgTh: 5\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "conflicting duplicate Content-Length",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "comma-list conflicting Content-Length",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5, 6\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "signed positive Content-Length",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: +5\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "negative Content-Length",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: -5\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "hex Content-Length",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0x10\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "u64 overflow Content-Length",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 99999999999999999999999\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "empty Content-Length",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nContent-Length: \r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "request Transfer-Encoding chunked followed by gzip (not final)",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "request Transfer-Encoding chunked twice",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked, chunked\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "request Transfer-Encoding without chunked",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: gzip\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "HTTP/1.0 Transfer-Encoding chunked",
      wire: b"POST / HTTP/1.0\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
    },
    ReqVector {
      name: "unknown Transfer-Encoding before chunked",
      wire: b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: bogus, chunked\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::NotImplemented),
    },
  ];

  for vec in vectors {
    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let stateless = parse_request_head_into(vec.wire, &mut slots, ParseOptions::strict());

    let mut conn = Connection::<Server, General>::new();
    let mut items = conn.handle(vec.wire);
    let conn_first = items.next();

    match vec.expected {
      Expected::Accept => {
        let s_head = stateless
          .unwrap_or_else(|e| panic!("[{}] stateless rejected valid request: {e}", vec.name))
          .unwrap_or_else(|| {
            panic!(
              "[{}] stateless returned Partial for valid request",
              vec.name
            )
          });
        match conn_first {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Request(creq),
            ..
          })) => {
            assert_eq!(
              s_head.consumed(),
              items.consumed(),
              "[{}] consumed",
              vec.name
            );
            assert_eq!(
              s_head.request_line().method,
              creq.method,
              "[{}] method",
              vec.name
            );
            assert_eq!(
              s_head.request_line().target,
              creq.target,
              "[{}] target",
              vec.name
            );
            assert_eq!(
              s_head.request_line().version,
              creq.version,
              "[{}] version",
              vec.name
            );
            assert_eq!(
              s_head.header_count(),
              view.field_count(),
              "[{}] count",
              vec.name
            );
            let s_fields: Vec<(&[u8], &[u8])> = s_head
              .headers()
              .map(|f| (f.name_bytes(), f.value()))
              .collect();
            let c_fields: Vec<(&[u8], &[u8])> =
              view.headers().map(|(n, v)| (n.as_bytes(), v)).collect();
            assert_eq!(s_fields, c_fields, "[{}] headers", vec.name);
          }
          other => panic!("[{}] conn expected Head, got {other:?}", vec.name),
        }
        assert!(
          check_httparse_request_accepts(vec.wire),
          "[{}] leniency tripwire failed: fulmar accepted a request httparse refused",
          vec.name
        );
      }
      Expected::Partial => {
        assert!(
          matches!(stateless, Ok(None)),
          "[{}] stateless expected Partial, got {stateless:?}",
          vec.name
        );
        assert!(
          matches!(conn_first, Ok(None)),
          "[{}] conn expected Partial, got {conn_first:?}",
          vec.name
        );
      }
      Expected::Reject(expected_status) => {
        let Err(s_err) = stateless else {
          panic!("[{}] stateless must reject", vec.name)
        };
        let c_err = match conn_first {
          Err(Error::Protocol(e)) => e,
          other => panic!(
            "[{}] conn must reject with Protocol error, got {other:?}",
            vec.name
          ),
        };
        assert_eq!(
          s_err, c_err,
          "[{}] stateless vs conn error mismatch",
          vec.name
        );
        assert_eq!(
          c_err.suggested_status(),
          expected_status,
          "[{}] suggested status mismatch for {c_err:?}",
          vec.name
        );
        assert!(
          !conn.wants_read(),
          "[{}] failed conn must stop reading",
          vec.name
        );
      }
    }
  }
}

#[test]
fn response_conformance_and_framing_anomalies() {
  let vectors: &[RespVector] = &[
    RespVector {
      name: "valid 200 OK with Content-Length",
      wire: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello",
      expected: Expected::Accept,
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "valid 200 with empty reason phrase",
      wire: b"HTTP/1.1 200 \r\nContent-Length: 0\r\n\r\n",
      expected: Expected::Accept,
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "valid 204 No Content",
      wire: b"HTTP/1.1 204 No Content\r\nX-Id: 1\r\n\r\n",
      expected: Expected::Accept,
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "valid 304 Not Modified",
      wire: b"HTTP/1.1 304 Not Modified\r\nETag: \"v1\"\r\n\r\n",
      expected: Expected::Accept,
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "valid 100 Continue interim",
      wire: b"HTTP/1.1 100 Continue\r\n\r\n",
      expected: Expected::Accept,
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "valid HEAD 200 with Content-Length",
      wire: b"HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n",
      expected: Expected::Accept,
      ctx: ResponseContext::Head,
    },
    RespVector {
      name: "response CL + TE conflict under Ordinary",
      wire: b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "response invalid 2-digit status code",
      wire: b"HTTP/1.1 99 Bad\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "response missing mandatory SP after status code (RFC 9112 §4)",
      wire: b"HTTP/1.1 200\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "response 4-digit status code",
      wire: b"HTTP/1.1 1000 OK\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "response 3DIGIT status code 000 (syntax-valid per RFC 9112 §4)",
      wire: b"HTTP/1.1 000 Custom\r\nContent-Length: 0\r\n\r\n",
      expected: Expected::Accept,
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "response non-digit status code",
      wire: b"HTTP/1.1 20a OK\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "response bare LF",
      wire: b"HTTP/1.1 200 OK\nContent-Length: 0\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "response CTL in reason phrase",
      wire: b"HTTP/1.1 200 O\x00K\r\nContent-Length: 0\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::BadRequest),
      ctx: ResponseContext::Ordinary,
    },
    RespVector {
      name: "response unsupported HTTP/2.0",
      wire: b"HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n",
      expected: Expected::Reject(SuggestedStatus::VersionNotSupported),
      ctx: ResponseContext::Ordinary,
    },
  ];

  for vec in vectors {
    let opts = ParseOptions::strict().with_response_context(vec.ctx);
    let mut slots = HeaderSlots::<MAX_HEADERS>::new();
    let stateless = parse_response_head_into(vec.wire, &mut slots, opts);

    let mut conn = Connection::<Client, General>::new();
    let mut out = [0u8; 128];
    let method = match vec.ctx {
      ResponseContext::Head => "HEAD",
      _ => "GET",
    };
    let host: &[(&str, &[u8])] = &[("Host", b"example.com")];
    conn
      .open_request(
        method,
        &Target::Origin {
          path_and_query: "/",
        },
        host,
        BodyPlan::None,
        &mut out,
      )
      .unwrap();
    let mut items = conn.handle(vec.wire);
    let conn_first = items.next();

    match vec.expected {
      Expected::Accept => {
        let s_head = stateless
          .unwrap_or_else(|e| panic!("[{}] stateless rejected valid response: {e}", vec.name))
          .unwrap_or_else(|| panic!("[{}] stateless returned Partial", vec.name));
        match conn_first {
          Ok(Some(Item::Head {
            view,
            line: StartLine::Status(cstatus),
            ..
          })) => {
            assert_eq!(
              s_head.consumed(),
              items.consumed(),
              "[{}] consumed",
              vec.name
            );
            assert_eq!(
              s_head.status_line().code,
              cstatus.code,
              "[{}] code",
              vec.name
            );
            assert_eq!(
              s_head.status_line().version,
              cstatus.version,
              "[{}] version",
              vec.name
            );
            assert_eq!(
              s_head.status_line().reason,
              cstatus.reason,
              "[{}] reason",
              vec.name
            );
            let s_fields: Vec<(&[u8], &[u8])> = s_head
              .headers()
              .map(|f| (f.name_bytes(), f.value()))
              .collect();
            let c_fields: Vec<(&[u8], &[u8])> =
              view.headers().map(|(n, v)| (n.as_bytes(), v)).collect();
            assert_eq!(s_fields, c_fields, "[{}] headers", vec.name);
          }
          other => panic!("[{}] conn expected Head, got {other:?}", vec.name),
        }
        assert!(
          check_httparse_response_accepts(vec.wire),
          "[{}] leniency tripwire failed: fulmar accepted response httparse refused",
          vec.name
        );
      }
      Expected::Partial => {
        assert!(
          matches!(stateless, Ok(None)),
          "[{}] stateless Partial",
          vec.name
        );
        assert!(
          matches!(conn_first, Ok(None)),
          "[{}] conn Partial",
          vec.name
        );
      }
      Expected::Reject(expected_status) => {
        let Err(s_err) = stateless else {
          panic!("[{}] stateless must reject", vec.name)
        };
        let c_err = match conn_first {
          Err(Error::Protocol(e)) => e,
          other => panic!("[{}] conn must reject, got {other:?}", vec.name),
        };
        assert_eq!(s_err, c_err, "[{}] stateless vs conn error", vec.name);
        assert_eq!(
          c_err.suggested_status(),
          expected_status,
          "[{}] status",
          vec.name
        );
      }
    }
  }
}

#[test]
fn chunked_conformance_anomalies_and_decoy_pipelining_isolation() {
  // A chunked request whose body is a decoy request, with chunk extensions (one
  // quoted), a zero size of several digits and a trailer, then a pipelined one.
  let decoy = b"GET /admin HTTP/1.1\r\nHost: evil\r\n\r\n";
  let decoy_body = format!(
    "{:x};ext=\"quoted \\\"val\\\"\";flag\r\n{}\r\n0000;last=1\r\nX-Checksum: ok\r\n\r\n",
    decoy.len(),
    core::str::from_utf8(decoy).unwrap()
  );
  let pipelined_second = b"GET /next HTTP/1.1\r\nHost: example.com\r\n\r\n";

  let mut stream = Vec::new();
  stream.extend_from_slice(
    b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n",
  );
  stream.extend_from_slice(decoy_body.as_bytes());
  stream.extend_from_slice(pipelined_second);

  // Fed byte by byte, the decoy must come out as body octets and never as a head,
  // and the pipelined request must begin right after the trailer section.
  let mut conn = Connection::<Server, General>::new();
  let mut buf = Vec::new();
  let mut start = 0usize;
  let mut heads = Vec::new();
  let mut body = Vec::new();
  let mut trailers = Vec::new();
  let mut out = [0u8; 256];

  for &byte in &stream {
    buf.push(byte);
    loop {
      let consumed = {
        let mut items = conn.handle(&buf[start..]);
        while let Some(item) = items.next().expect("valid pipelined stream must not error") {
          match item {
            Item::Head {
              line: StartLine::Request(req),
              ..
            } => {
              let path = match req.target {
                Target::Origin { path_and_query } => path_and_query.to_owned(),
                _ => String::new(),
              };
              heads.push((req.method.to_owned(), path, req.version));
            }
            Item::BodyChunk { data, .. } => body.extend_from_slice(data),
            Item::Trailer { name, value, .. } => {
              trailers.push((name.to_owned(), value.to_vec()));
            }
            Item::ExchangeComplete { .. } => {}
            other => panic!("unexpected item: {other:?}"),
          }
        }
        items.consumed()
      };
      start += consumed;
      if conn.is_awaiting_send() {
        let _ = conn
          .send_response(
            200,
            b"OK",
            &[("Content-Length", b"0" as &[u8])][..],
            BodyPlan::None,
            &mut out,
          )
          .unwrap();
        continue;
      }
      break;
    }
  }

  assert_eq!(start, stream.len());
  assert_eq!(
    heads,
    vec![
      ("POST".to_owned(), "/up".to_owned(), Version::Http11),
      ("GET".to_owned(), "/next".to_owned(), Version::Http11),
    ]
  );
  assert_eq!(body, decoy);
  assert_eq!(trailers, vec![("X-Checksum".to_owned(), b"ok".to_vec())]);

  // The stateless readers must reach the same body, trailer and end offset.
  let raw = decoy_body.as_bytes();
  let (chunk_data, after_chunk) = match parse_chunk(raw, usize::MAX).unwrap().unwrap() {
    ParsedChunk::Data(s) => (s.data(), s.consumed()),
    ParsedChunk::Last(_) => panic!("expected Data chunk"),
  };
  assert_eq!(chunk_data, decoy);
  let after_last = match parse_chunk(&raw[after_chunk..], usize::MAX)
    .unwrap()
    .unwrap()
  {
    ParsedChunk::Last(last) => after_chunk + last.consumed(),
    ParsedChunk::Data(_) => panic!("expected Last chunk"),
  };
  let mut tslots = HeaderSlots::<8>::new();
  let parsed_trailers = parse_chunk_trailers_into(&raw[after_last..], &mut tslots)
    .unwrap()
    .unwrap();
  assert_eq!(after_last + parsed_trailers.consumed(), raw.len());
  assert_eq!(parsed_trailers.header_count(), 1);
  assert_eq!(parsed_trailers.get(0).unwrap().name(), "X-Checksum");
  assert_eq!(parsed_trailers.get(0).unwrap().value(), b"ok");

  // Malformed framing is refused by `parse_chunk` and by `Connection` alike.
  // `usize::MAX` leaves the grammar as the only thing that can refuse.
  let bad_chunks: &[(&str, &[u8])] = &[
    (
      "leading space before chunk size",
      b" 4\r\nabcd\r\n0\r\n\r\n",
    ),
    (
      "trailing space after chunk size",
      b"4 \r\nabcd\r\n0\r\n\r\n",
    ),
    ("plus sign on chunk size", b"+4\r\nabcd\r\n0\r\n\r\n"),
    ("minus sign on chunk size", b"-4\r\nabcd\r\n0\r\n\r\n"),
    ("0x prefix on chunk size", b"0x4\r\nabcd\r\n0\r\n\r\n"),
    ("u64 overflow chunk size", b"10000000000000000\r\n"),
    ("bare LF after chunk size", b"4\nabcd\r\n0\r\n\r\n"),
    (
      "bare CR in chunk extension",
      b"4;a=b\rc\r\nabcd\r\n0\r\n\r\n",
    ),
    (
      "unclosed quoted chunk ext",
      b"4;a=\"unclosed\r\nabcd\r\n0\r\n\r\n",
    ),
    ("missing CRLF after chunk data", b"4\r\nabcdXX0\r\n\r\n"),
    ("bare LF after chunk data", b"4\r\nabcd\n0\r\n\r\n"),
  ];
  for &(name, body_bytes) in bad_chunks {
    assert!(
      parse_chunk(body_bytes, usize::MAX).is_err(),
      "[{name}] stateless parse_chunk must reject"
    );
    let mut full = Vec::from(
      &b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"[..],
    );
    full.extend_from_slice(body_bytes);
    let mut c = Connection::<Server, General>::new();
    let mut items = c.handle(&full);
    let mut saw_err = false;
    loop {
      match items.next() {
        Ok(Some(_)) => {}
        Ok(None) => break,
        Err(Error::Protocol(_)) => {
          saw_err = true;
          break;
        }
        Err(other) => panic!("[{name}] unexpected error {other:?}"),
      }
    }
    assert!(saw_err, "[{name}] Connection must reject malformed chunk");
  }

  assert!(parse_chunk_size(b"0x4\r\n").is_err());
  assert!(parse_chunk_size(b"+1\r\n").is_err());
  assert!(parse_chunk_size(b"1\n").is_err());
  assert!(parse_chunk_size(b"10000000000000000\r\n").is_err());

  // The same for trailer sections.
  let bad_trailers: &[(&str, &[u8])] = &[
    ("trailer obs-fold", b"X-A: 1\r\n cont\r\n\r\n"),
    ("trailer bare LF", b"X-A: 1\n\r\n"),
    ("trailer missing colon", b"NoColon\r\n\r\n"),
    ("trailer CTL in value", b"X-A: bad\x07\r\n\r\n"),
  ];
  for &(name, trailer_bytes) in bad_trailers {
    let mut slots = HeaderSlots::<8>::new();
    assert!(
      parse_chunk_trailers_into(trailer_bytes, &mut slots).is_err(),
      "[{name}] stateless trailer parser must reject"
    );
    assert!(slots.is_empty());

    let mut full = Vec::from(
      &b"POST /up HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n"[..],
    );
    full.extend_from_slice(trailer_bytes);
    let mut c = Connection::<Server, General>::new();
    let mut items = c.handle(&full);
    let mut saw_err = false;
    loop {
      match items.next() {
        Ok(Some(_)) => {}
        Ok(None) => break,
        Err(Error::Protocol(_)) => {
          saw_err = true;
          break;
        }
        Err(other) => panic!("[{name}] unexpected trailer error {other:?}"),
      }
    }
    assert!(saw_err, "[{name}] Connection must reject malformed trailer");
  }
}
