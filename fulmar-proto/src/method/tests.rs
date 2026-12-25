use super::*;

const KNOWN: [(Method, &str); 9] = [
  (Method::GET, "GET"),
  (Method::HEAD, "HEAD"),
  (Method::POST, "POST"),
  (Method::PUT, "PUT"),
  (Method::DELETE, "DELETE"),
  (Method::CONNECT, "CONNECT"),
  (Method::OPTIONS, "OPTIONS"),
  (Method::TRACE, "TRACE"),
  (Method::PATCH, "PATCH"),
];

#[test]
fn a_known_method_is_its_constant() {
  for (method, name) in KNOWN {
    assert_eq!(Method::new(name).unwrap(), method);
    assert_eq!(method.as_str(), name);
    assert_eq!(method.to_string(), name);

    let lower = Method::new(&name.to_ascii_lowercase()).unwrap();
    assert_ne!(lower, method);
    assert!(!lower.is_safe() && !lower.is_idempotent());
  }
}

#[test]
fn any_token_is_a_method() {
  for name in [
    "PROPFIND",
    "M-SEARCH",
    "x",
    "!#$%&'*+-.^_`|~",
    "A-METHOD-OF-MORE-THAN-23-BYTES",
  ] {
    let method = Method::new(name).unwrap();
    assert_eq!(method.as_str(), name);
    assert_eq!(method, Method::new(name).unwrap());
    assert!(!method.is_safe() && !method.is_idempotent());
  }
}

#[test]
fn what_is_no_token_is_refused_with_its_offset() {
  for (name, at) in [
    ("", 0),
    (" GET", 0),
    ("GET ", 3),
    ("G\u{e9}T", 1),
    ("GET\r\n", 3),
  ] {
    let error = Method::new(name).unwrap_err();
    assert_eq!(
      (error.kind(), error.at()),
      (InvalidRequestKind::Method, at),
      "{name:?}"
    );
  }
}

#[test]
fn the_constants_are_patterns() {
  let name = |method: &Method| match *method {
    Method::GET => "get",
    Method::POST => "post",
    _ => "another",
  };
  assert_eq!(name(&Method::new("GET").unwrap()), "get");
  assert_eq!(name(&Method::POST), "post");
  assert_eq!(name(&Method::new("get").unwrap()), "another");
}
