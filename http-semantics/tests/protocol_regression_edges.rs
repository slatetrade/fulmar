#![forbid(unsafe_code)]

use http_semantics::{
  forwarding::{MessageSide, is_connection_specific},
  grammar::{ListError, ParamValue},
  media::{MediaError, media_type, mime_content_type},
  multipart::{Framer, MultipartError},
  range::{ContentRange, Pos, RangeError, RangeSpec, RangesSpecifier, Resolved},
};
use std::time::{Duration, Instant};

struct StackBuf<const N: usize> {
  buf: [u8; N],
  len: usize,
}

impl<const N: usize> StackBuf<N> {
  const fn new() -> Self {
    Self {
      buf: [0u8; N],
      len: 0,
    }
  }

  fn push_bytes(&mut self, bytes: &[u8]) {
    let end = self.len + bytes.len();
    assert!(end <= N, "stack buffer overflow");
    self.buf[self.len..end].copy_from_slice(bytes);
    self.len = end;
  }

  fn push_usize(&mut self, mut n: usize) {
    if n == 0 {
      self.push_bytes(b"0");
      return;
    }
    let mut digits = [0u8; 20];
    let mut pos = digits.len();
    while n > 0 {
      pos -= 1;
      digits[pos] = b'0' + (n % 10) as u8;
      n /= 10;
    }
    self.push_bytes(&digits[pos..]);
  }

  fn as_slice(&self) -> &[u8] {
    &self.buf[..self.len]
  }
}

#[test]
fn range_bytes_rejects_non_ascii_unicode_decimal_digits() {
  // RFC 9110 §14.1.1 / §14.1.2: first-pos, last-pos, and suffix-length are 1*DIGIT (ASCII 0-9).
  let unicode_range_headers = [
    // Arabic-Indic digits (U+0660..U+0669)
    "bytes=\u{0660}-\u{0669}",
    "bytes=0-\u{0669}",
    "bytes=\u{0661}-",
    "bytes=-\u{0665}\u{0660}\u{0660}",
    "BYTES=\u{0660}-\u{0669}",
    // Extended Arabic-Indic digits (U+06F0..U+06F5)
    "bytes=\u{06F0}-\u{06F5}",
    // Devanagari digits (U+0966..U+096F)
    "bytes=\u{0966}-\u{096F}",
    // Fullwidth ASCII digits (U+FF10..U+FF19)
    "bytes=\u{FF10}-\u{FF19}",
    // Valid first range followed by a range with Unicode digits must fail the whole set.
    "bytes=0-10, \u{0661}\u{0661}-\u{0662}\u{0660}",
    // Overflow-length ASCII prefix followed by a Unicode digit must still fail as malformed.
    "bytes=99999999999999999999999999\u{0660}-",
  ];

  for raw in unicode_range_headers {
    assert_eq!(
      RangesSpecifier::parse(raw.as_bytes()).unwrap_err(),
      RangeError::MalformedSpecifier,
      "non-ASCII digits must be rejected in Range: {raw:?}"
    );
  }

  for raw in [
    "bytes \u{0660}-\u{0669}/100",
    "bytes 0-9/\u{0661}\u{0660}\u{0660}",
    "bytes */\u{FF11}\u{FF10}\u{FF10}",
  ] {
    assert_eq!(
      ContentRange::parse(raw.as_bytes()).unwrap_err(),
      RangeError::MalformedContentRange,
      "non-ASCII digits must be rejected in Content-Range: {raw:?}"
    );
  }

  // Positive control: ASCII decimal digits parse and resolve cleanly.
  let parsed = RangesSpecifier::parse(b"bytes=0-9, -5").expect("valid ASCII bytes range");
  assert_eq!(parsed.len(), 2);
  assert_eq!(
    parsed.spec(0),
    Some(RangeSpec::Int {
      first: Pos::Exact(0),
      last: Some(Pos::Exact(9)),
    })
  );
  assert_eq!(
    parsed.spec(1),
    Some(RangeSpec::Suffix {
      length: Pos::Exact(5),
    })
  );
  assert_eq!(parsed.resolve(0, 100), Some(Resolved::Range(0, 9)));
  assert_eq!(parsed.resolve(1, 100), Some(Resolved::Range(95, 99)));
}

#[test]
fn connection_specific_strips_nominated_with_non_utf8_and_preserves_h2_allowed_headers() {
  let connection: [&[u8]; 3] = [
    b"x-hop-a, \xff\xfe, x-hop-b",
    b"\x80\x81, X-Hop-C",
    b"keep-alive, te, \xc0\xaf",
  ];

  for side in [MessageSide::Request, MessageSide::Response] {
    // RFC 9113 §8.2.2 connection-specific headers are always stripped.
    for always in [
      "Connection",
      "Proxy-Connection",
      "Keep-Alive",
      "Transfer-Encoding",
      "Upgrade",
    ] {
      assert!(
        is_connection_specific(side, always, b"value", connection),
        "{side:?} must strip {always}"
      );
    }

    // Every field nominated across any Connection line is stripped even alongside non-UTF-8 bytes.
    for nominated in ["x-hop-a", "X-HOP-B", "x-hop-c"] {
      assert!(
        is_connection_specific(side, nominated, b"1", connection),
        "{side:?} must strip nominated {nominated}"
      );
    }

    // Trailer, Proxy-Authorization, and Proxy-Authenticate stay when not nominated in Connection.
    for preserved in [
      "Trailer",
      "trailer",
      "Proxy-Authorization",
      "proxy-authorization",
      "Proxy-Authenticate",
      "proxy-authenticate",
    ] {
      assert!(
        !is_connection_specific(side, preserved, b"v", connection),
        "{side:?} must preserve {preserved}"
      );
    }
  }

  // RFC 9113 §8.2.2: TE: trailers stays on requests even when Connection lists "te",
  // while non-trailers values and response TE are stripped without panicking on non-UTF-8.
  assert!(!is_connection_specific(
    MessageSide::Request,
    "te",
    b"trailers",
    connection
  ));
  assert!(!is_connection_specific(
    MessageSide::Request,
    "TE",
    b" \tTrailers ",
    connection
  ));
  assert!(is_connection_specific(
    MessageSide::Response,
    "te",
    b"trailers",
    connection
  ));
  for bad_te in [b"gzip".as_slice(), b"trailers, deflate", b"\xff\xfe"] {
    assert!(
      is_connection_specific(MessageSide::Request, "te", bad_te, connection),
      "request TE: {bad_te:?} must be stripped"
    );
  }

  // Non-UTF-8 bytes adjacent to a token without a comma do not match that token,
  // while a comma-separated token behind them still matches without panicking.
  let adjacent: [&[u8]; 1] = [b"\xffx-adjacent, x-real"];
  assert!(!is_connection_specific(
    MessageSide::Request,
    "x-adjacent",
    b"1",
    adjacent
  ));
  assert!(is_connection_specific(
    MessageSide::Request,
    "x-real",
    b"1",
    adjacent
  ));

  // Purely non-UTF-8 Connection values never panic and leave non-nominated headers intact.
  let raw_non_utf8: [&[u8]; 1] = [b"\x80\x81\xff"];
  for name in [
    "trailer",
    "proxy-authorization",
    "proxy-authenticate",
    "accept",
  ] {
    assert!(!is_connection_specific(
      MessageSide::Request,
      name,
      b"1",
      raw_non_utf8
    ));
  }
}

#[test]
fn media_type_parses_many_unused_rfc2231_continuations_on_stack_without_alloc() {
  let count = if cfg!(miri) { 256usize } else { 4_096usize };

  let mut ct = StackBuf::<49_152>::new();
  ct.push_bytes(b"multipart/form-data; boundary=abc");
  for i in 0..count {
    ct.push_bytes(b"; p*");
    ct.push_usize(i);
    ct.push_bytes(b"=v");
  }

  let parsed = media_type(ct.as_slice()).expect("valid HTTP media-type with RFC 2231 params");
  assert_eq!(parsed.ty(), "multipart");
  assert_eq!(parsed.subtype(), "form-data");
  let mut seen = 0usize;
  let mut boundary_found = false;
  for item in parsed.params() {
    let (name, value) = item.expect("valid parameter");
    if seen == 0 {
      assert_eq!(name, b"boundary");
      assert!(matches!(value, ParamValue::Token(b"abc")));
      boundary_found = true;
    } else {
      assert!(name.starts_with(b"p*"));
      assert!(matches!(value, ParamValue::Token(b"v")));
    }
    seen += 1;
  }
  assert!(boundary_found);
  assert_eq!(seen, count + 1);

  // RFC 2045 MIME parser walks the same stack-resident continuation list without allocation.
  let mime = mime_content_type(ct.as_slice()).expect("valid MIME Content-Type");
  assert_eq!(mime.ty(), "multipart");
  assert_eq!(mime.subtype(), "form-data");
  assert_eq!(mime.params().count(), count + 1);

  // Extended charset-tagged RFC 2231 continuations (p*0*=utf-8''a; p*1*=b; ...).
  let mut ext = StackBuf::<49_152>::new();
  ext.push_bytes(b"text/plain; charset=utf-8; p*0*=utf-8''a");
  for i in 1..count {
    ext.push_bytes(b"; p*");
    ext.push_usize(i);
    ext.push_bytes(b"*=b");
  }
  let ext_mt = media_type(ext.as_slice()).expect("valid extended RFC 2231 continuation params");
  assert_eq!(ext_mt.ty(), "text");
  assert_eq!(ext_mt.subtype(), "plain");
  assert_eq!(ext_mt.params().count(), count + 1);
}

#[test]
fn media_type_parameter_parsing_is_linear_on_crafted_quoted_and_semicolon_inputs() {
  let n = if cfg!(miri) { 256usize } else { 16_384usize };
  let semis = if cfg!(miri) { 512usize } else { 32_768usize };

  // Build > 64 KiB input with thousands of quoted parameters carrying semicolons and escapes.
  let mut quoted_input = Vec::with_capacity(n * 24 + 16);
  quoted_input.extend_from_slice(b"text/plain");
  for i in 0..n {
    quoted_input.extend_from_slice(b"; p");
    quoted_input.extend_from_slice(i.to_string().as_bytes());
    quoted_input.extend_from_slice(b"=\"a;b;\\\"c\\\\;d\"");
  }

  let mut semi_input = Vec::with_capacity(semis + 32);
  semi_input.extend_from_slice(b"text/plain");
  semi_input.resize(semi_input.len() + semis, b';');
  semi_input.extend_from_slice(b"charset=utf-8");

  let mut unterminated = quoted_input.clone();
  unterminated.extend_from_slice(b"; tail=\"unterminated;still;open");

  let start = Instant::now();

  let mt = media_type(&quoted_input).expect("crafted quoted parameters parse cleanly");
  assert_eq!(mt.ty(), "text");
  assert_eq!(mt.subtype(), "plain");
  let mut count = 0usize;
  let mut first_unescaped = Vec::new();
  let mut last_unescaped = Vec::new();
  for item in mt.params() {
    let (_, value) = item.expect("valid quoted param");
    if count == 0 {
      first_unescaped.extend(value.unescaped());
    }
    if count + 1 == n {
      last_unescaped.extend(value.unescaped());
    }
    count += 1;
  }
  assert_eq!(count, n);
  assert_eq!(first_unescaped, b"a;b;\"c\\;d");
  assert_eq!(last_unescaped, b"a;b;\"c\\;d");

  let mt_semis = media_type(&semi_input).expect("empty semicolon slots parse cleanly");
  let mut semi_params = mt_semis.params();
  let (name, val) = semi_params
    .next()
    .expect("charset param present")
    .expect("valid param");
  assert_eq!(name, b"charset");
  assert!(matches!(val, ParamValue::Token(b"utf-8")));
  assert!(semi_params.next().is_none());

  // Malformed tail exercises the cold fallback path without backtracking.
  assert_eq!(
    media_type(&unterminated).unwrap_err(),
    MediaError::Parameters(ListError::UnterminatedQuotedString)
  );

  // RFC 2045 MIME parser also handles thousands of crafted quoted parameters linearly.
  let mime = mime_content_type(&quoted_input).expect("MIME parser handles crafted quoted params");
  assert_eq!(mime.params().count(), n);

  if !cfg!(miri) {
    let elapsed = start.elapsed();
    assert!(
      elapsed < Duration::from_secs(2),
      "media-type parsing exceeded linear time bound: {elapsed:?}"
    );
  }
}

#[test]
fn media_type_retains_structured_syntax_suffix_and_framer_rejects_empty_boundary() {
  for (raw, want_ty, want_subtype) in [
    (
      b"multipart/form-data+json; boundary=x".as_slice(),
      "multipart",
      "form-data+json",
    ),
    (
      b"multipart/form-data+xml; boundary=x",
      "multipart",
      "form-data+xml",
    ),
    (
      b"MULTIPART/FORM-DATA+JSON; boundary=x",
      "MULTIPART",
      "FORM-DATA+JSON",
    ),
    (
      b"multipart/form-data+cbor; boundary=\"x\"",
      "multipart",
      "form-data+cbor",
    ),
  ] {
    let parsed = media_type(raw).expect("valid RFC 9110 media-type");
    assert_eq!(parsed.ty(), want_ty);
    assert_eq!(parsed.subtype(), want_subtype);
    assert!(
      !parsed.subtype().eq_ignore_ascii_case("form-data"),
      "structured syntax suffix must remain part of subtype for {raw:?}"
    );
  }

  // Empty quoted boundary yields an empty ParamValue rather than disappearing.
  let empty_quoted =
    media_type(b"multipart/form-data; boundary=\"\"").expect("syntactically valid media-type");
  let mut params = empty_quoted.params();
  let (name, value) = params
    .next()
    .expect("boundary parameter present")
    .expect("valid param");
  assert_eq!(name, b"boundary");
  assert!(matches!(value, ParamValue::Quoted(b"")));
  assert_eq!(value.unescaped().count(), 0);
  assert!(params.next().is_none());

  // Empty unquoted or valueless boundary parameters fail media-type parsing directly.
  assert_eq!(
    media_type(b"multipart/form-data; boundary=").unwrap_err(),
    MediaError::Parameters(ListError::NotAToken)
  );
  assert_eq!(
    media_type(b"multipart/form-data; boundary").unwrap_err(),
    MediaError::ValuelessParameter
  );

  // Multipart framer strictly rejects empty and trailing-space boundaries (RFC 2046 §5.1.1).
  assert_eq!(
    Framer::new(b"", 2048).unwrap_err(),
    MultipartError::InvalidBoundary
  );
  assert_eq!(
    Framer::new(b" ", 2048).unwrap_err(),
    MultipartError::InvalidBoundary
  );
  assert_eq!(
    Framer::with_scratch(b"", [0u8; 64], 64).unwrap_err(),
    MultipartError::InvalidBoundary
  );
  assert_eq!(
    Framer::with_scratch(b" ", [0u8; 64], 64).unwrap_err(),
    MultipartError::InvalidBoundary
  );
}
