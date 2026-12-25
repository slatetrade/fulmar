use super::*;
use crate::{BodyLength, Limits, Origin, Scheme, Version};

const RESERVED_IN_THREE_CASES: [[&str; 3]; 4] = [
  ["content-length", "Content-Length", "CONTENT-LENGTH"],
  [
    "transfer-encoding",
    "Transfer-Encoding",
    "tRANSFER-eNCODING",
  ],
  ["expect", "Expect", "EXPECT"],
  ["upgrade", "Upgrade", "upgradE"],
];

/// What was wrong, and where.
fn reason<T>(result: Result<T, InvalidRequest>) -> (InvalidRequestKind, usize) {
  let error = result.err().unwrap();
  (error.kind(), error.at())
}

#[test]
fn the_target_is_kept_byte_for_byte() {
  for (scheme, authority, target, path, query) in [
    ("https", "h", "/a%2fb%2Fc", "/a%2fb%2Fc", None),
    ("https", "h", "//a//b/", "//a//b/", None),
    ("https", "h", "/./a/../b/.", "/./a/../b/.", None),
    ("https", "h", "/a;v=1;w", "/a;v=1;w", None),
    ("https", "h", "/a?", "/a", Some("")),
    ("https", "h", "/a?b?c=/d", "/a", Some("b?c=/d")),
    ("https", "h", "/a?a=b&a=b&=", "/a", Some("a=b&a=b&=")),
    ("https", "h", "/~%7e!$&'()*+,=:@", "/~%7e!$&'()*+,=:@", None),
    ("HTTPS", "API.Example.COM", "/A", "/A", None),
    ("https", "h:443", "/", "/", None),
    ("http", "h:080", "/", "/", None),
    ("http", "10.0.0.1:8080", "/", "/", None),
    ("https", "[2001:DB8::1]:8443", "/x", "/x", None),
  ] {
    let uri = format!("{scheme}://{authority}{target}");
    let request = Request::get(&uri).unwrap();
    let head = request.head();
    assert_eq!(head.scheme().as_str(), scheme.to_ascii_lowercase());
    assert_eq!(head.authority(), authority);
    assert_eq!(head.path_and_query(), target);
    assert_eq!((head.path(), head.query()), (path, query));
    assert_eq!(head.origin().unwrap(), Origin::parse(&uri).unwrap());
  }
}

#[test]
fn an_empty_path_becomes_a_slash() {
  for (uri, target, query) in [
    ("https://h", "/", None),
    ("https://h?q", "/?q", Some("q")),
    ("https://h?", "/?", Some("")),
    ("https://h?/a", "/?/a", Some("/a")),
  ] {
    let request = Request::get(uri).unwrap();
    let head = request.head();
    assert_eq!((head.authority(), head.path()), ("h", "/"));
    assert_eq!((head.path_and_query(), head.query()), (target, query));
  }
  // A colon without a port is no part of the host field.
  let request = Request::get("https://h:/a").unwrap();
  assert_eq!(request.head().authority(), "h");
}

#[test]
fn request_new_refuses() {
  use InvalidRequestKind::{Authority, Connect, Method as NoMethod, Scheme, Uri};

  for (uri, kind, at) in [
    ("ws://h/", Scheme, 0),
    ("wss://h/", Scheme, 0),
    ("ftp://h/", Scheme, 0),
    ("https:/a", Authority, 6),
    ("https://", Authority, 8),
    ("https:///a", Authority, 8),
    ("https://:443/", Authority, 8),
    ("https://user@h/", Authority, 8),
    ("https://user:secret@h/", Authority, 8),
    ("https://h:0/", Authority, 10),
    ("https://h:65536/", Authority, 10),
    ("https://a%41/", Authority, 9),
    ("https://h/a#b", Uri, 11),
    ("https://h/#", Uri, 10),
    ("https://h/a b", Uri, 11),
    ("https://h/%zz", Uri, 10),
    ("https://h\r\nx: y", Uri, 9),
    ("/a", Uri, 0),
    ("", Uri, 0),
  ] {
    assert_eq!(reason(Request::get(uri)), (kind, at), "{uri:?}");
    assert_eq!(reason(Origin::parse(uri)), (kind, at), "{uri:?}");
  }

  let connect = Request::new(Method::CONNECT, "https://h/");
  assert_eq!(reason(connect), (Connect, 0));
  assert_eq!(reason(Method::new("GE T")), (NoMethod, 2));
}

#[test]
fn reserved_fields_are_refused_on_a_request() {
  for names in RESERVED_IN_THREE_CASES {
    for name in names {
      let request = Request::get("https://h").unwrap().with_field(name, "1");
      assert_eq!(reason(request), (InvalidRequestKind::Reserved, 0));

      // An answer takes them, and so does whoever goes past the call.
      let response = Response::new(StatusCode::OK).with_field(name, "1").unwrap();
      assert!(response.fields().contains(name));
      let mut request = Request::get("https://h").unwrap();
      let fields = request.head_mut().fields_mut();
      fields.append(name, "1").unwrap();
      assert!(request.head().fields().contains(name));
    }
  }

  let request = |name, value| Request::get("https://h").unwrap().with_field(name, value);
  let field = |kind, at| (InvalidRequestKind::Field(kind), at);
  assert_eq!(
    reason(request("a b", "1")),
    field(InvalidFieldKind::Name, 1)
  );
  assert_eq!(
    reason(request("a", "1\n")),
    field(InvalidFieldKind::Value, 1)
  );
  assert_eq!(
    reason(request("a", " 1")),
    field(InvalidFieldKind::Space, 0)
  );
  let request = request("Content-Type", "a").unwrap();
  assert_eq!(request.head().fields().get("content-type"), Some(&b"a"[..]));
}

#[test]
fn an_upgrade_has_its_own_call() {
  let get = || Request::get("https://h/chat").unwrap();
  assert_eq!(get().head().protocol(), None);
  for protocol in ["websocket", "WebSocket", "h2c", "HTTP/2.0, SHTTP/1.3"] {
    let request = get().with_upgrade(protocol).unwrap();
    assert_eq!(request.head().protocol(), Some(protocol));
    assert!(request.head().fields().is_empty());
  }

  let field = |kind, at| (InvalidRequestKind::Field(kind), at);
  let no_protocol = field(InvalidFieldKind::Value, 0);
  for protocol in ["", "web socket", "a,", ",a", "a/", "a/b/c", "\"a\""] {
    assert_eq!(reason(get().with_upgrade(protocol)), no_protocol);
  }
  let line = get().with_upgrade("a\r\nb: c");
  assert_eq!(reason(line), field(InvalidFieldKind::Value, 1));
  let space = get().with_upgrade("websocket ");
  assert_eq!(reason(space), field(InvalidFieldKind::Space, 9));
}

#[test]
fn safe_methods_are_marked_and_no_other() {
  let uri = "https://h";
  for (method, safe) in [
    ("GET", true),
    ("HEAD", true),
    ("OPTIONS", true),
    ("TRACE", true),
    ("POST", false),
    ("PUT", false),
    ("DELETE", false),
    ("PATCH", false),
    ("get", false),
    ("PROPFIND", false),
  ] {
    let request = Request::new(Method::new(method).unwrap(), uri).unwrap();
    assert_eq!(request.options().is_idempotent(), safe, "{method}");
    for yes in [true, false] {
      let request = request.try_clone().unwrap().with_idempotent(yes);
      assert_eq!(request.options().is_idempotent(), yes);
    }
  }

  for (request, method, safe) in [
    (Request::get(uri), Method::GET, true),
    (Request::post(uri), Method::POST, false),
    (Request::put(uri), Method::PUT, false),
    (Request::patch(uri), Method::PATCH, false),
    (Request::delete(uri), Method::DELETE, false),
  ] {
    let request = request.unwrap();
    assert_eq!(request.head().method(), &method);
    assert_eq!(request.options().is_idempotent(), safe);
  }
}

#[test]
fn options_say_what_the_calls_have_set() {
  let request = Request::get("https://h").unwrap();
  let options = request.options();
  assert!(options.retries());
  assert!(!options.expects_continue() && !options.early_data() && !options.after_refusal());
  assert_eq!(options.lane(), Lane::Normal);
  assert_eq!((options.priority(), options.total_timeout()), (None, None));
  assert_eq!(options.max_body(), None);
  for wait in [Wait::ResponseHead, Wait::Body, Wait::Write] {
    assert_eq!(options.limit_for(wait), None);
  }

  let second = Duration::from_secs(1);
  let urgent = Priority::new(0, true).unwrap();
  let mut request = request
    .with_retry(false)
    .with_expect_continue(true)
    .with_early_data(true)
    .with_lane(Lane::Urgent)
    .with_priority(urgent)
    .with_total_timeout(second)
    .with_limit_for(Wait::Body, Some(second))
    .with_limit_for(Wait::Write, None)
    .with_max_body(None);
  request.options_mut().set_after_refusal(true);
  let copy = request.try_clone().unwrap();
  for options in [request.options(), copy.options()] {
    assert!(!options.retries());
    assert!(options.expects_continue() && options.early_data() && options.after_refusal());
    assert_eq!(options.lane(), Lane::Urgent);
    assert_eq!(options.priority(), Some(urgent));
    assert_eq!(options.total_timeout(), Some(second));
    assert_eq!(options.limit_for(Wait::ResponseHead), None);
    assert_eq!(options.limit_for(Wait::Body), Some(Some(second)));
    assert_eq!(options.limit_for(Wait::Write), Some(None));
    assert_eq!(options.max_body(), Some(None));
  }
  let limit = Limits::server().max_body_bytes();
  let request = request.with_max_body(limit);
  assert_eq!(request.options().max_body(), Some(limit));
}

#[test]
fn a_message_comes_apart_and_together() {
  let mut trailers = Fields::new();
  trailers.append("x-checksum", "1").unwrap();
  let request = Request::post("https://h/a?b")
    .unwrap()
    .with_field("x-key", "2")
    .unwrap()
    .with_body(Body::full_with_trailers(b"abc".to_vec(), trailers));
  let copy = request.try_clone().unwrap();
  for request in [request, copy] {
    assert_eq!(request.body().length(), BodyLength::Exact(3));
    let request = request.map_body(|body| vec![body]);
    let (head, mut body, options) = request.into_parts();
    let request = Request::from_parts(head, body.remove(0), options);
    assert_eq!(request.head().version(), Version::Http11);
    assert_eq!(request.head().scheme(), Scheme::Https);
    assert_eq!(request.head().path_and_query(), "/a?b");
    assert_eq!(request.head().fields().get("x-key"), Some(&b"2"[..]));
    assert_eq!(request.into_body().length(), BodyLength::Exact(3));
  }

  let info = Arc::new(ConnectInfo::new(None).with_version(Version::H2));
  let mut response = Response::new(StatusCode::CREATED)
    .with_field("location", "/a/1")
    .unwrap()
    .with_body("abcd");
  assert!(response.info().is_none());
  assert_eq!(response.head().version(), Version::Http11);
  response
    .head_mut()
    .fields_mut()
    .set("location", "/a/2")
    .unwrap();
  *response.body_mut() = Body::from("abcde");
  let (head, body, info) = response.with_info(info).into_parts();
  let response = Response::from_parts(head, body, info).map_body(|body| body.length());
  assert_eq!(response.status(), StatusCode::CREATED);
  assert_eq!(response.fields().get("location"), Some(&b"/a/2"[..]));
  assert_eq!(response.info().unwrap().version(), Some(Version::H2));
  assert_eq!(response.body(), &BodyLength::Exact(5));
  assert_eq!(response.into_body(), BodyLength::Exact(5));
}

#[test]
fn a_redirected_answer_says_where_it_came_from() {
  let response = Response::new(StatusCode::OK).with_body("abcd");
  assert_eq!(response.redirected_to(), None);
  let printed = format!("{response:?}");
  assert!(printed.contains("has_redirected_to: false"), "{printed}");

  let uri = "https://h/elsewhere?key=value";
  let response = response.with_redirected_to(String::from(uri));
  assert_eq!(response.redirected_to(), Some(uri));
  let printed = format!("{response:?}");
  assert!(printed.contains("has_redirected_to: true"), "{printed}");
  assert!(!printed.contains("elsewhere"), "{printed}");

  let response = response.map_body(|body| body.length());
  assert_eq!(response.redirected_to(), Some(uri));
  assert_eq!(response.body(), &BodyLength::Exact(4));

  let (head, body, info) = response.into_parts();
  let response = Response::from_parts(head, body, info);
  assert_eq!(response.redirected_to(), None);
}
