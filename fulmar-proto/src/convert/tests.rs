use super::*;
use crate::{
  RequestHead, TlsInfo, TlsVersion,
  testing::{fixed, run},
};
use std::{future::poll_fn, time::Duration};

#[test]
fn every_token_is_a_method_on_both_sides() {
  for byte in 0..=u8::MAX {
    let name = [b'x', byte];
    let ours = Method::from_wire(&name).ok();
    let theirs = http::Method::from_bytes(&name).ok();
    assert_eq!(ours.clone().map(http::Method::from), theirs, "{byte}");
    assert_eq!(theirs.map(Method::from), ours, "{byte}");
  }
  for (ours, theirs) in [
    (Method::GET, http::Method::GET),
    (Method::HEAD, http::Method::HEAD),
    (Method::POST, http::Method::POST),
    (Method::PUT, http::Method::PUT),
    (Method::DELETE, http::Method::DELETE),
    (Method::CONNECT, http::Method::CONNECT),
    (Method::OPTIONS, http::Method::OPTIONS),
    (Method::TRACE, http::Method::TRACE),
    (Method::PATCH, http::Method::PATCH),
  ] {
    assert_eq!(http::Method::from(ours.clone()), theirs);
    assert_eq!(Method::from(theirs), ours);
  }
  let long = "A-METHOD-THAT-IS-LONGER-THAN-ANY-OTHER";
  assert_eq!(http::Method::from(Method::new(long).unwrap()), long);
}

#[test]
fn every_status_is_one_on_both_sides() {
  for code in 0..=1_100 {
    let ours = StatusCode::new(code);
    let theirs = http::StatusCode::from_u16(code).ok();
    assert_eq!(ours.map(http::StatusCode::from), theirs);
    assert_eq!(theirs.map(StatusCode::from), ours);
  }
}

#[test]
fn versions_there_and_back() {
  for version in [Version::Http10, Version::Http11, Version::H2, Version::H3] {
    assert_eq!(Version::from(http::Version::from(version)), version);
  }
  assert_eq!(http::Version::from(Version::H2), http::Version::HTTP_2);
  assert_eq!(Version::from(http::Version::HTTP_09), Version::Http10);
}

/// The lines, with their marks.
fn lines(fields: &Fields) -> Vec<(&str, &[u8], bool)> {
  fields
    .iter()
    .map(|line| (line.name(), line.value(), line.is_sensitive()))
    .collect()
}

#[test]
fn fields_there_and_back() {
  let mut fields = Fields::new();
  for (name, value) in [
    ("x-b", &b"1"[..]),
    ("set-cookie", b"a=1"),
    ("x-a", b""),
    ("x-key", b"\xe9\xff inside\tit"),
    ("set-cookie", b"b=2"),
    ("x-b", b"2"),
  ] {
    fields.append(name, value).unwrap();
  }
  fields.mark_sensitive("X-Key").unwrap();
  // The lines of one name are together, and each name stands where it came first.
  let together: [(&str, &[u8], bool); 6] = [
    ("x-b", b"1", false),
    ("x-b", b"2", false),
    ("set-cookie", b"a=1", true),
    ("set-cookie", b"b=2", true),
    ("x-a", b"", false),
    ("x-key", b"\xe9\xff inside\tit", true),
  ];
  let mut map = HeaderMap::try_from(&fields).unwrap();
  let mut back = Fields::from(&map);
  assert_eq!(lines(&back), together);
  // A map has the mark on a value, and so it is on that line alone.
  back.append("x-key", "later").unwrap();
  assert!(!back.iter().last().unwrap().is_sensitive());

  map.insert("x-a", HeaderValue::from_static(" \tspaces around \t"));
  let trimmed = Fields::from(&map);
  assert_eq!(trimmed.get("x-a"), Some(&b"spaces around"[..]));
  assert!(lines(&Fields::from(&HeaderMap::new())).is_empty());
}

/// More names than a `HeaderMap` has room for.
fn too_many() -> Fields {
  let mut fields = Fields::new();
  for number in 0..24_577 {
    fields.append(&format!("x-{number}"), "").unwrap();
  }
  fields
}

#[test]
fn what_does_not_fit_into_a_map_is_an_error() {
  assert!(HeaderMap::try_from(&too_many()).is_err());
  // Lines of one name take one place, however many there are.
  let mut fields = Fields::new();
  for _ in 0..30_000 {
    fields.append("x-a", "1").unwrap();
  }
  assert_eq!(HeaderMap::try_from(&fields).unwrap().len(), 30_000);

  let mut request = Request::get("https://h/").unwrap();
  *request.head_mut().fields_mut() = too_many();
  assert!(http::Request::try_from(request).is_err());
  let mut response = Response::new(StatusCode::OK);
  *response.head_mut().fields_mut() = too_many();
  assert!(http::Response::try_from(response).is_err());

  // Trailers too, and the end after them is no clean one.
  let mut body = Body::full_with_trailers(fixed(b""), too_many());
  for _ in 0..2 {
    let frame = run(poll_fn(|cx| Pin::new(&mut body).poll_frame(cx)));
    let error = frame.unwrap().unwrap_err();
    assert_eq!(error.kind(), ErrorKind::Refused(Limit::Head));
  }
}

#[test]
fn requests_there_and_back() {
  let uri = "https://API.example:8443/a%2fb//c?q=%20&q";
  let request = Request::post(uri)
    .unwrap()
    .with_field("x-a", "1")
    .unwrap()
    .with_total_timeout(Duration::from_secs(3))
    .with_body("body");
  let theirs = http::Request::try_from(request).unwrap();
  assert_eq!(theirs.uri().to_string(), uri);
  assert_eq!(theirs.method(), http::Method::POST);
  assert_eq!(theirs.headers()["x-a"], "1");

  let ours = Request::try_from(theirs).unwrap();
  let head: &RequestHead = ours.head();
  assert_eq!(head.authority(), "API.example:8443");
  assert_eq!(head.path_and_query(), "/a%2fb//c?q=%20&q");
  assert_eq!(lines(head.fields()), [("x-a", &b"1"[..], false)]);
  let limit = ours.options().total_timeout();
  assert_eq!(limit, Some(Duration::from_secs(3)));
  assert_eq!(run(ours.into_body().collect(9)).unwrap(), b"body");

  // Without options in it, it is as a new one.
  let theirs = http::Request::get("http://h/").body(()).unwrap();
  assert!(Request::try_from(theirs).unwrap().options().is_idempotent());

  for uri in ["/only/a/path", "*", "h:443", "ftp://h/"] {
    let theirs = http::Request::get(uri).body(()).unwrap();
    assert!(Request::try_from(theirs).is_err(), "{uri}");
  }
}

#[test]
fn responses_there_and_back() {
  let tls = TlsInfo::new(TlsVersion::Tls13, 0x1301);
  let info = Arc::new(ConnectInfo::new(None).with_tls(tls));
  let response = Response::new(StatusCode::NOT_FOUND)
    .with_field("content-length", "4")
    .unwrap()
    .with_body("body")
    .with_info(info.clone());
  let theirs = http::Response::try_from(response).unwrap();
  assert_eq!(theirs.status(), http::StatusCode::NOT_FOUND);
  assert_eq!(theirs.version(), http::Version::HTTP_11);
  let ours = Response::from(theirs);
  assert_eq!(ours.status(), StatusCode::NOT_FOUND);
  assert_eq!(ours.fields().get("content-length"), Some(&b"4"[..]));
  assert!(Arc::ptr_eq(ours.info().unwrap(), &info));

  let theirs = http::Response::new(());
  assert!(Response::from(theirs).info().is_none());
}

/// Trailers of one line.
fn trailers() -> Fields {
  let mut trailers = Fields::new();
  trailers.append("x-checksum", "1").unwrap();
  trailers
}

#[test]
fn http_there_and_back() {
  // A known body: its length, its end and its trailers.
  let body = Body::full_with_trailers(fixed(b"body"), trailers());
  assert_eq!(body.size_hint().exact(), Some(4));
  assert!(!body.is_end_stream());
  let mut body = Body::from_http(body);
  assert_eq!(body.length(), BodyLength::Exact(4));
  assert_eq!(run(body.data()).unwrap().unwrap(), "body");
  assert!(run(body.data()).is_none());
  assert_eq!(lines(&body.trailers().unwrap()), lines(&trailers()));

  // Trailers alone are no end either.
  let body = Body::full_with_trailers(fixed(b""), trailers());
  assert!(!body.is_end_stream());
  let mut body = Body::from_http(body);
  assert!(run(body.data()).is_none());
  assert!(body.trailers().is_some());
  assert!(Body::empty().is_end_stream());

  // An error in the middle comes through as it was, and stays.
  let (mut sender, body) = Body::channel(9);
  assert_eq!(body.size_hint().exact(), None);
  run(sender.send(fixed(b"ab"))).unwrap();
  sender.fail(Error::new(ErrorKind::Reset, RetryClass::Unknown).with_code(8));
  let mut body = Body::from_http(body);
  assert_eq!(run(body.data()).unwrap().unwrap(), "ab");
  for _ in 0..2 {
    let error = run(body.data()).unwrap().unwrap_err();
    assert_eq!((error.kind(), error.code()), (ErrorKind::Reset, Some(8)));
  }

  // One of somebody else becomes a source.
  let theirs: Box<dyn StdError + Send + Sync> = "theirs".into();
  let error = from_outside(theirs);
  assert_eq!(error.kind(), ErrorKind::BodySource);
  assert_eq!(error.source().unwrap().to_string(), "theirs");
}
