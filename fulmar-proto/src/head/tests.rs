use super::*;
use proptest::{collection::vec, prelude::*};

/// What an application can see of some fields.
fn lines(fields: &Fields) -> Vec<(String, Vec<u8>, bool)> {
  let line = |line: crate::Field<'_>| {
    (
      line.name().to_owned(),
      line.value().to_vec(),
      line.is_sensitive(),
    )
  };
  fields.iter().map(line).collect()
}

/// A builder with everything that a GET needs.
fn a_get(version: Version) -> HeadBuilder {
  let mut builder = HeadBuilder::new(version);
  builder.method(b"GET");
  builder.scheme(b"https");
  builder.authority(b"api.example");
  builder.path(b"/a?b");
  builder
}

#[test]
fn a_head_has_the_parts_that_came() {
  let mut builder = HeadBuilder::new(Version::H2);
  builder.path(b"/orders?dry=1");
  builder.field(b"X-One", b"1", false);
  builder.authority(b"API.example:8443");
  builder.scheme(b"HTTPS");
  builder.method(b"POST");
  builder.protocol(b"websocket");
  builder.field(b"x-key", b"2", true);
  builder.field(b"x-key", b"3", false);

  let head = builder.request().unwrap();
  assert_eq!(head.method(), &Method::POST);
  assert_eq!(
    (head.version(), head.scheme()),
    (Version::H2, Scheme::Https)
  );
  assert_eq!(head.authority(), "API.example:8443");
  assert_eq!((head.path(), head.query()), ("/orders", Some("dry=1")));
  assert_eq!(head.path_and_query(), "/orders?dry=1");
  assert_eq!(head.protocol(), Some("websocket"));
  assert_eq!(
    head.origin().unwrap().to_string(),
    "https://api.example:8443"
  );
  let expected = [
    ("x-one".to_owned(), b"1".to_vec(), false),
    ("x-key".to_owned(), b"2".to_vec(), true),
    ("x-key".to_owned(), b"3".to_vec(), false),
  ];
  assert_eq!(lines(head.fields()), expected);

  // A part that comes again takes the place of the first.
  builder.authority(b"h");
  builder.path(b"/");
  let head = builder.request().unwrap();
  assert_eq!((head.authority(), head.path_and_query()), ("h", "/"));

  // What is lent can also be taken, and nothing is left then.
  assert_eq!(lines(builder.take_request().unwrap().fields()), expected);
  assert!(builder.request().is_err());
  assert!(builder.fields().unwrap().is_empty());
}

#[test]
fn an_answer_and_trailers_come_out_of_the_same_builder() {
  let mut builder = HeadBuilder::new(Version::H3).with_capacity(64, 4);
  builder.status(b"404");
  builder.field(b"server", b"x", false);
  let head = builder.response().unwrap();
  assert_eq!(
    (head.status(), head.version()),
    (StatusCode::NOT_FOUND, Version::H3)
  );
  assert_eq!(head.fields().get("server"), Some(&b"x"[..]));

  // The fields are the same ones, whichever way they are lent.
  builder.field(b"date", b"y", false);
  assert_eq!(builder.fields().unwrap().len(), 2);
  assert_eq!(builder.response().unwrap().fields().len(), 2);
  assert_eq!(builder.take_response().unwrap().fields().len(), 2);
  assert!(builder.response().is_err());

  builder.field(b"x-checksum", b"1", false);
  assert_eq!(builder.take_fields().unwrap().len(), 1);
  assert!(builder.fields().unwrap().is_empty());
}

#[test]
fn the_builder_says_what_is_missing() {
  let refused = |builder: &mut HeadBuilder| {
    let error = builder.request().unwrap_err();
    // Taking is refused in the same way, and takes nothing.
    assert_eq!(builder.take_request().unwrap_err(), error);
    assert_eq!(builder.request().unwrap_err(), error);
    (error.kind(), error.at())
  };
  let incomplete = (InvalidRequestKind::Incomplete, 0);
  let no_path = (InvalidRequestKind::Path, 0);

  type Part = fn(&mut HeadBuilder);
  let method: Part = |builder| builder.method(b"GET");
  let scheme: Part = |builder| builder.scheme(b"http");
  let path: Part = |builder| builder.path(b"/");
  for parts in [&[scheme, path][..], &[method, path], &[method, scheme], &[]] {
    let mut builder = HeadBuilder::new(Version::Http11);
    parts.iter().for_each(|part| part(&mut builder));
    assert_eq!(refused(&mut builder), incomplete);
  }
  // Nobody has to name a host: HTTP/1.0 did not.
  let mut builder = HeadBuilder::new(Version::Http10);
  [method, scheme, path]
    .iter()
    .for_each(|part| part(&mut builder));
  let head = builder.request().unwrap();
  assert_eq!((head.authority(), head.origin()), ("", None));

  // The path has to fit to the method.
  for (method, path, expected) in [
    ("GET", "/", None),
    ("GET", "*", Some(no_path)),
    ("GET", "a/b", Some(no_path)),
    ("GET", "?q", Some(no_path)),
    ("GET", "", Some(incomplete)),
    ("OPTIONS", "*", None),
    ("OPTIONS", "/", None),
    ("OPTIONS", "*/", Some(no_path)),
    ("CONNECT", "/", Some(no_path)),
    ("CONNECT", "", None),
  ] {
    let mut builder = a_get(Version::H2);
    builder.method(method.as_bytes());
    builder.path(path.as_bytes());
    match expected {
      Some(expected) => assert_eq!(refused(&mut builder), expected, "{method} {path}"),
      None => assert_eq!(builder.request().unwrap().path_and_query(), path),
    }
  }

  // A tunnel needs somebody to go to. An extended CONNECT is a request like any other.
  let mut builder = HeadBuilder::new(Version::H2);
  builder.method(b"CONNECT");
  assert_eq!(refused(&mut builder), incomplete);
  builder.scheme(b"https");
  assert_eq!(refused(&mut builder), incomplete);
  builder.authority(b"h:443");
  assert_eq!(builder.request().unwrap().path(), "");
  builder.protocol(b"websocket");
  assert_eq!(refused(&mut builder), incomplete);
  builder.path(b"/chat");
  assert_eq!(builder.request().unwrap().protocol(), Some("websocket"));

  let mut builder = HeadBuilder::new(Version::H2);
  builder.field(b"a", b"b", false);
  let error = builder.response().unwrap_err();
  assert_eq!((error.kind(), error.at()), incomplete);
}

#[test]
fn the_first_part_that_cannot_be_taken_is_named() {
  let field = |kind| InvalidRequestKind::Field(kind);
  type Part = fn(&mut HeadBuilder);
  let parts: [(Part, InvalidRequestKind, usize); 11] = [
    (|b| b.method(b"G T"), InvalidRequestKind::Method, 1),
    (|b| b.method(b""), InvalidRequestKind::Method, 0),
    (|b| b.method(&[b'M'; 24]), InvalidRequestKind::Method, 23),
    (|b| b.scheme(b"ftp"), InvalidRequestKind::Scheme, 0),
    (|b| b.authority(b"h\xff"), InvalidRequestKind::Authority, 1),
    (|b| b.path(b"/a\xff"), InvalidRequestKind::Path, 2),
    (|b| b.protocol(b"\xff"), field(InvalidFieldKind::Value), 0),
    (|b| b.status(b"99"), InvalidRequestKind::Incomplete, 0),
    (|b| b.status(b"+20"), InvalidRequestKind::Incomplete, 0),
    (|b| b.status(b"2000"), InvalidRequestKind::Incomplete, 0),
    (
      |b| b.field(&[b'n'; 70_000], b"", false),
      field(InvalidFieldKind::TooLong),
      65_535,
    ),
  ];
  for (part, kind, at) in parts {
    let mut builder = a_get(Version::H2);
    builder.status(b"200");
    part(&mut builder);
    // A good part does not make up for it.
    builder.method(b"GET");
    builder.scheme(b"http");
    builder.scheme(b"gopher");
    let fault = InvalidRequest::new(kind, at);
    assert_eq!(builder.request().unwrap_err(), fault);
    assert_eq!(builder.response().unwrap_err(), fault);
    assert_eq!(builder.fields().unwrap_err(), fault);
    assert_eq!(builder.take_fields().unwrap_err(), fault);

    builder.clear();
    assert!(builder.fields().unwrap().is_empty());
  }
}

#[test]
fn cookies_are_joined_once() {
  let split = |version| {
    let mut builder = a_get(version);
    for (name, value) in [
      ("a", "1"),
      ("cookie", "b=2"),
      ("c", "3"),
      ("Cookie", "d=4; e=5"),
      ("cookie", ""),
      ("f", "6"),
    ] {
      builder.field(name.as_bytes(), value.as_bytes(), false);
    }
    builder
  };
  let text = |fields: &Fields| -> Vec<String> {
    let line = |line: crate::Field<'_>| {
      let mark = if line.is_sensitive() { "!" } else { "" };
      format!("{mark}{}: {}", line.name(), line.value().escape_ascii())
    };
    fields.iter().map(line).collect()
  };
  let joined = ["a: 1", "!cookie: b=2; d=4; e=5", "c: 3", "f: 6"];

  for version in [Version::H2, Version::H3] {
    let mut builder = split(version);
    assert_eq!(text(builder.request().unwrap().fields()), joined);
    // Lending it once more changes nothing, and a line that comes later joins the others.
    assert_eq!(text(builder.request().unwrap().fields()), joined);
    builder.field(b"cookie", b"g=7", false);
    let cookie = builder.fields().unwrap().get_single("cookie");
    assert_eq!(cookie, Ok(Some(&b"b=2; d=4; e=5; g=7"[..])));

    assert_eq!(
      text(split(version).take_request().unwrap().fields()),
      joined
    );
    assert_eq!(text(&split(version).take_fields().unwrap()), joined);
  }
  for version in [Version::Http10, Version::Http11] {
    let head = split(version).take_request().unwrap();
    assert_eq!(head.fields().len(), 6);
    assert_eq!(head.fields().get_all("cookie").count(), 3);
  }
}

#[test]
fn many_cookies_cost_no_more_than_one_large_one() {
  const LINES: usize = 20_000;
  let mut builder = a_get(Version::H3);
  for _ in 0..LINES {
    builder.field(b"cookie", b"x", false);
  }
  // Nothing is joined before the head is asked for, so no line is copied more than once for all
  // that come behind it.
  assert_eq!(builder.request.fields.len(), LINES);

  let head = builder.take_request().unwrap();
  assert_eq!(head.fields().len(), 1);
  let cookie = head.fields().get("cookie").unwrap();
  assert_eq!(cookie.len(), LINES + 2 * (LINES - 1));
  assert!(cookie.chunks(3).all(|crumb| b"x; ".starts_with(crumb)));
}

#[test]
fn set_capacity_and_target_capacity_size_the_next_taken_head() {
  let mut builder = HeadBuilder::new(Version::H2);
  builder.set_capacity(64, 8);
  builder.set_target_capacity(64);
  assert_eq!(builder.request.text.capacity(), 0);
  assert_eq!(builder.request.fields.len(), 0);

  builder.method(b"GET");
  builder.scheme(b"https");
  builder.authority(b"api.example");
  builder.path(b"/ok");
  builder.field(b"x-a", b"1", false);
  builder.field(b"x-b", b"2", false);
  let small = builder.take_request().unwrap();
  assert_eq!(small.text.capacity(), 64);
  assert_eq!(small.fields.len(), 2);

  // A 30-field request behind the small hint grows cleanly and keeps every field intact.
  builder.method(b"GET");
  builder.scheme(b"https");
  builder.authority(b"api.example");
  builder.path(b"/many");
  for i in 0..30usize {
    let name = format!("x-field-{i:02}");
    let val = format!("value-{i:02}");
    builder.field(name.as_bytes(), val.as_bytes(), false);
  }
  let large = builder.take_request().unwrap();
  assert_eq!(large.fields().len(), 30);
  for i in 0..30usize {
    let name = format!("x-field-{i:02}");
    let val = format!("value-{i:02}");
    assert_eq!(large.fields().get(&name), Some(val.as_bytes()));
  }
}

proptest! {
  #[test]
  fn builder_and_append_agree(
    input in vec(("[!#$%&'*+.^_`|~0-9A-Za-z-]{1,20}", "([!-~]([ -~]{0,30}[!-~])?)?", any::<bool>()), 0..20),
  ) {
    let mut builder = HeadBuilder::new(Version::Http11);
    let mut fields = Fields::new();
    for (name, value, sensitive) in &input {
      builder.field(name.as_bytes(), value.as_bytes(), *sensitive);
      fields.append(name, value).unwrap();
    }
    let mut expected = lines(&fields);
    for ((.., marked), (.., sensitive)) in expected.iter_mut().zip(&input) {
      *marked |= sensitive;
    }
    prop_assert_eq!(lines(builder.fields().unwrap()), expected.clone());
    prop_assert_eq!(lines(&builder.take_fields().unwrap()), expected);
  }
}
