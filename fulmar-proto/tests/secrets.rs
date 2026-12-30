//! What a log must not get: no `Debug` and no `Display` prints what a message carries.

use fulmar_proto::{
  Body, Bytes, ConnectInfo, Error, ErrorKind, Fields, HeadBuilder, Limits, Method, OptionsError,
  Origin, Request, Response, RetryClass, Scheme, SendError, StatusCode, Timeouts, TlsInfo,
  TlsVersion, Version,
  pool::{PoolLimits, PoolStats, Want},
};
use std::{
  fmt::{Debug, Display},
  io,
  sync::Arc,
};

/// What stands in every place that can have a secret.
const MARKER: &str = "s3cret";

/// Whether the marker is in it, as text in any case or as a list of bytes.
fn shows(printed: &str) -> bool {
  let printed = printed.to_ascii_lowercase();
  let without_space: String = printed.split_whitespace().collect();
  let bytes: Vec<_> = MARKER.bytes().map(|byte| byte.to_string()).collect();
  printed.contains(MARKER) || without_space.contains(&bytes.join(","))
}

fn debug_is_silent(value: &dyn Debug) {
  for printed in [format!("{value:?}"), format!("{value:#?}")] {
    assert!(!shows(&printed), "{printed}");
  }
}

fn is_silent<T: Debug + Display>(value: &T) {
  debug_is_silent(value);
  let printed = value.to_string();
  assert!(!shows(&printed), "{printed}");
}

fn fields() -> Fields {
  let mut fields = Fields::new();
  fields.append("x-s3cret", MARKER).unwrap();
  fields.append("authorization", "Bearer s3cret").unwrap();
  fields
}

/// A source error whose own text has the marker.
fn source() -> io::Error {
  let source = io::Error::other(MARKER);
  assert!(shows(&source.to_string()) && shows(&format!("{source:?}")));
  source
}

#[test]
fn the_marker_is_found() {
  assert!(shows("a S3cret b"));
  assert!(shows(&format!("{:?}", MARKER.as_bytes())));
  assert!(shows(&format!("{:#?}", MARKER.as_bytes())));
  assert!(!shows("s3cre, 115, 51"));
}

#[test]
fn nothing_secret_is_printed() {
  let uri = "https://s3cret.example/s3cret?key=s3cret";
  let request = Request::new(Method::POST, uri)
    .unwrap()
    .with_field("x-s3cret", MARKER)
    .unwrap()
    .with_upgrade(MARKER)
    .unwrap()
    .with_body(Body::full_with_trailers(
      MARKER.as_bytes().to_vec(),
      fields(),
    ));
  let head = request.head();
  for carried in [
    head.authority(),
    head.path(),
    head.query().unwrap(),
    head.protocol().unwrap(),
    head.fields().iter().next().unwrap().name(),
  ] {
    assert!(shows(carried), "the marker is not where it should be");
  }
  debug_is_silent(&request);
  debug_is_silent(head);
  debug_is_silent(head.fields());
  debug_is_silent(&head.fields().iter().next().unwrap());
  debug_is_silent(request.body());
  debug_is_silent(request.options());
  // The type of a body is the caller's, and may print whatever it likes.
  debug_is_silent(&request.try_clone().unwrap().map_body(|_| MARKER));

  let tls = TlsInfo::new(TlsVersion::Tls13, 0x1301)
    .with_server_name("s3cret.example")
    .with_protocol(MARKER.as_bytes())
    .with_peer_certificates([Bytes::copy_from_slice(MARKER.as_bytes())]);
  debug_is_silent(&tls);
  let info = ConnectInfo::new(None).with_tls(tls);
  debug_is_silent(&info);

  let response = Response::new(StatusCode::OK)
    .with_field("set-cookie", "a=s3cret")
    .unwrap()
    .with_body(MARKER)
    .with_info(Arc::new(info))
    .with_redirected_to(uri.to_owned());
  assert!(shows(response.redirected_to().unwrap()));
  debug_is_silent(&response);
  debug_is_silent(response.head());
  let head = response.head().clone();
  debug_is_silent(&response.map_body(|_| MARKER));

  let mut builder = HeadBuilder::new(Version::H2);
  builder.method(b"GET");
  builder.scheme(b"https");
  builder.authority(b"s3cret");
  builder.path(b"/s3cret");
  builder.protocol(b"s3cret");
  builder.field(b"x-s3cret", b"s3cret", true);
  debug_is_silent(&builder);
  builder.scheme(b"s3cret");
  debug_is_silent(&builder);
  is_silent(&builder.request().unwrap_err());

  let error = Error::new(ErrorKind::ProxyRefused, RetryClass::Unknown)
    .with_code(1)
    .with_head(head)
    .with_source(source());
  is_silent(&error);
  debug_is_silent(&error.kind());
  is_silent(&SendError::new(error, Some(Box::new(request))));
  is_silent(&OptionsError::new("max_idle").with_source(source()));
}

#[test]
fn a_refusal_does_not_repeat_what_it_refuses() {
  for uri in [
    "https://user:s3cret@h/",
    "https://h/#s3cret",
    "https://s3cret%41/",
    "s3cret://h/",
    "https://h/s3cret\n",
  ] {
    is_silent(&Request::get(uri).unwrap_err());
    is_silent(&Origin::parse(uri).unwrap_err());
  }
  is_silent(&Origin::new(Scheme::Https, "a s3cret", 1).unwrap_err());
  is_silent(&Method::new("s3cret method").unwrap_err());

  let mut fields = Fields::new();
  is_silent(&fields.append("s3cret name", "x").unwrap_err());
  is_silent(&fields.set("x", "s3cret\r\n").unwrap_err());
  let request = || Request::get("https://h").unwrap();
  is_silent(&request().with_field("x", " s3cret").unwrap_err());
  is_silent(&request().with_upgrade("s3cret/").unwrap_err());
}

/// The one type whose text is what it stands for.
#[test]
fn an_origin_is_printed_as_a_uri_only() {
  let origin = Origin::parse("https://s3cret.example/").unwrap();
  debug_is_silent(&origin);
  assert_eq!(origin.to_string(), "https://s3cret.example");
}

#[test]
fn numbers_are_printed() {
  let numbers = [
    format!("{:?}", Limits::client()),
    format!("{:?}", Timeouts::server()),
    format!("{:?}", PoolLimits::default()),
    format!("{:?}", PoolStats::default().with_busy(1_024)),
    format!("{:?}", Want::new()),
  ];
  for (printed, number) in numbers.iter().zip(["65536", "75s", "1024", "1024", "H3"]) {
    assert!(printed.contains(number), "{printed}");
  }
  let peer = "192.0.2.1:443".parse::<std::net::SocketAddr>().unwrap();
  let printed = format!("{:?}", ConnectInfo::new(peer));
  assert!(printed.contains("192.0.2.1:443"), "{printed}");
}
