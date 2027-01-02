#![forbid(unsafe_code)]

use fulmar_proto::{
  Fields, HeadBuilder, Method, Request, Response, StatusCode, Version,
  pool::{Checkout, Dialed, Go, Pool, PoolLimits, Shared, Want},
};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct NoShared;

impl Shared for NoShared {
  fn version(&self) -> Version {
    Version::H2
  }

  fn is_open(&self) -> bool {
    false
  }

  fn free_streams(&self) -> usize {
    0
  }

  fn queued(&self) -> usize {
    0
  }
}

fn checkout_exclusive(pool: &mut Pool<u32, NoShared, u32>, now: Instant, conn: u32) {
  let want = Want::new().with_fresh(true);
  assert_eq!(pool.checkout(now, want), Checkout::Go(Go::Dial));
  let mut settled = pool.dialed(now, want, Some(conn), Dialed::Exclusive(conn), |_, _| {});
  assert_eq!(settled.next(), Some(Checkout::Go(Go::Take(conn))));
}

#[test]
fn credential_and_cookie_headers_are_sensitive_by_default() {
  // Direct Fields::append marks all four built-in secret headers regardless of case.
  let mut fields = Fields::new();
  for (name, value) in [
    ("Authorization", "Bearer tok-1"),
    ("PROXY-AUTHORIZATION", "Basic dXNlcjpwYXNz"),
    ("Cookie", "sid=abc"),
    ("Set-Cookie", "sid=xyz; HttpOnly"),
    ("authorization", "Digest qop=auth"),
    ("proxy-authorization", "Bearer proxy-tok"),
    ("cookie", "pref=dark"),
    ("set-cookie", "csrf=999"),
  ] {
    fields.append(name, value).expect("valid sensitive field");
  }
  assert_eq!(fields.len(), 8);
  assert!(
    fields.iter().all(|line| line.is_sensitive()),
    "every credential and cookie line must be sensitive by default"
  );

  // Ordinary headers and prefix-similar names stay non-sensitive by default.
  for (name, value) in [
    ("Host", "example.com"),
    ("Accept", "application/json"),
    ("Content-Type", "text/plain"),
    ("Proxy-Authenticate", "Basic realm=\"p\""),
    ("Authorization-Hint", "none"),
    ("Cookie-Extra", "1"),
    ("Set-Cookie-Hint", "1"),
  ] {
    fields.append(name, value).expect("valid ordinary field");
  }
  for line in fields.iter() {
    let expected = matches!(
      line.name(),
      "authorization" | "proxy-authorization" | "cookie" | "set-cookie"
    );
    assert_eq!(
      line.is_sensitive(),
      expected,
      "unexpected sensitivity on {}",
      line.name()
    );
  }

  // Built-in sensitivity survives set, remove, and clear (unlike user-added marks).
  fields.mark_sensitive("x-api-token").expect("mark custom");
  fields
    .set("Authorization", "Bearer tok-2")
    .expect("set auth");
  assert_eq!(fields.remove("cookie"), 2);
  fields
    .append("Cookie", "fresh=1")
    .expect("re-append cookie");
  assert_eq!(fields.get_all("authorization").count(), 1);
  assert_eq!(fields.get_all("cookie").count(), 1);
  assert!(
    fields
      .iter()
      .filter(|l| matches!(l.name(), "authorization" | "cookie"))
      .all(|l| l.is_sensitive())
  );

  fields.clear();
  for name in [
    "Authorization",
    "Proxy-Authorization",
    "Cookie",
    "Set-Cookie",
  ] {
    fields.append(name, "v").expect("append after clear");
  }
  fields
    .append("x-api-token", "not-marked-after-clear")
    .expect("append custom after clear");
  for line in fields.iter() {
    let expected = line.name() != "x-api-token";
    assert_eq!(
      line.is_sensitive(),
      expected,
      "post-clear sensitivity on {}",
      line.name()
    );
  }

  // Request and Response builders preserve default sensitivity.
  let req = Request::get("https://example.com/resource")
    .expect("valid request")
    .with_field("Authorization", "Bearer r1")
    .expect("auth")
    .with_field("Proxy-Authorization", "Basic p1")
    .expect("proxy-auth")
    .with_field("Cookie", "s=1")
    .expect("cookie")
    .with_field("Accept", "*/*")
    .expect("accept");
  for line in req.head().fields().iter() {
    let expected = line.name() != "accept";
    assert_eq!(
      line.is_sensitive(),
      expected,
      "request sensitivity on {}",
      line.name()
    );
  }

  let resp = Response::new(StatusCode::OK)
    .with_field("Set-Cookie", "a=1")
    .expect("set-cookie 1")
    .with_field("Set-Cookie", "b=2")
    .expect("set-cookie 2")
    .with_field("Content-Type", "application/json")
    .expect("content-type");
  for line in resp.fields().iter() {
    let expected = line.name() == "set-cookie";
    assert_eq!(
      line.is_sensitive(),
      expected,
      "response sensitivity on {}",
      line.name()
    );
  }

  // HeadBuilder under HTTP/2 forces sensitivity on all 4 headers even when `sensitive = false`,
  // including across RFC 9113 §8.2.3 split-cookie joining.
  let mut builder = HeadBuilder::new(Version::H2);
  builder.method(Method::GET.as_str().as_bytes());
  builder.scheme(b"https");
  builder.authority(b"example.com");
  builder.path(b"/orders");
  builder.field(b"authorization", b"Bearer h2", false);
  builder.field(b"proxy-authorization", b"Basic h2", false);
  builder.field(b"cookie", b"a=1", false);
  builder.field(b"cookie", b"b=2", false);
  builder.field(b"user-agent", b"client/1", false);
  let h2_req = builder.request().expect("valid H2 request");
  assert_eq!(h2_req.fields().get("cookie"), Some(b"a=1; b=2".as_slice()));
  for line in h2_req.fields().iter() {
    let expected = line.name() != "user-agent";
    assert_eq!(
      line.is_sensitive(),
      expected,
      "H2 request sensitivity on {}",
      line.name()
    );
  }

  builder.clear();
  builder.status(b"200");
  builder.field(b"set-cookie", b"sid=1", false);
  builder.field(b"set-cookie", b"csrf=2", false);
  builder.field(b"content-type", b"text/plain", false);
  let h2_resp = builder.response().expect("valid H2 response");
  for line in h2_resp.fields().iter() {
    let expected = line.name() == "set-cookie";
    assert_eq!(
      line.is_sensitive(),
      expected,
      "H2 response sensitivity on {}",
      line.name()
    );
  }

  builder.clear();
  builder.field(b"authorization", b"Digest x", false);
  builder.field(b"x-digest", b"sha256=1", false);
  let h2_trailers = builder.fields().expect("valid H2 trailers");
  for line in h2_trailers.iter() {
    let expected = line.name() == "authorization";
    assert_eq!(
      line.is_sensitive(),
      expected,
      "H2 trailer sensitivity on {}",
      line.name()
    );
  }
}

#[test]
fn header_names_preserve_underscores_and_hyphens_distinctly() {
  let mut fields = Fields::new();
  fields
    .append("X_Forwarded_For", "10.0.0.1")
    .expect("underscore header valid token");
  fields
    .append("X-Forwarded-For", "198.51.100.7")
    .expect("hyphen header valid token");

  assert_eq!(fields.len(), 2);
  let entries: Vec<(&str, &[u8])> = fields.iter().map(|f| (f.name(), f.value())).collect();
  assert_eq!(
    entries,
    [
      ("x_forwarded_for", b"10.0.0.1".as_slice()),
      ("x-forwarded-for", b"198.51.100.7".as_slice()),
    ]
  );

  // Case-insensitive lookup never aliases '_' to '-' or CGI HTTP_* keys.
  assert_eq!(
    fields.get("X-Forwarded-For"),
    Some(b"198.51.100.7".as_slice())
  );
  assert_eq!(
    fields.get("x-forwarded-for"),
    Some(b"198.51.100.7".as_slice())
  );
  assert_eq!(fields.get("X_Forwarded_For"), Some(b"10.0.0.1".as_slice()));
  assert_eq!(fields.get("x_forwarded_for"), Some(b"10.0.0.1".as_slice()));
  assert_eq!(fields.get("HTTP_X_FORWARDED_FOR"), None);
  assert_eq!(fields.get("http_x_forwarded_for"), None);

  assert_eq!(
    fields.get_single("X-Forwarded-For"),
    Ok(Some(b"198.51.100.7".as_slice()))
  );
  assert_eq!(
    fields.get_single("X_Forwarded_For"),
    Ok(Some(b"10.0.0.1".as_slice()))
  );
  assert_eq!(
    fields.get_all("x-forwarded-for").collect::<Vec<_>>(),
    [b"198.51.100.7".as_slice()]
  );
  assert_eq!(
    fields.get_all("x_forwarded_for").collect::<Vec<_>>(),
    [b"10.0.0.1".as_slice()]
  );

  // An underscore-named client header never satisfies or mutates a hyphenated lookup.
  let mut only_underscore = Fields::new();
  only_underscore
    .append("X_Forwarded_For", "10.0.0.1")
    .expect("append underscore");
  assert!(!only_underscore.contains("X-Forwarded-For"));
  assert_eq!(only_underscore.get("X-Forwarded-For"), None);
  assert_eq!(only_underscore.remove("X-Forwarded-For"), 0);
  assert_eq!(only_underscore.len(), 1);

  only_underscore
    .set("X-Forwarded-For", "203.0.113.9")
    .expect("set hyphenated");
  assert_eq!(only_underscore.len(), 2);
  assert_eq!(
    only_underscore.get("X_Forwarded_For"),
    Some(b"10.0.0.1".as_slice())
  );
  assert_eq!(
    only_underscore.get("X-Forwarded-For"),
    Some(b"203.0.113.9".as_slice())
  );
  assert_eq!(only_underscore.remove("X_Forwarded_For"), 1);
  assert_eq!(
    only_underscore.get("X-Forwarded-For"),
    Some(b"203.0.113.9".as_slice())
  );
  assert_eq!(only_underscore.get("X_Forwarded_For"), None);

  // Sensitivity rules also keep '_' and '-' distinct.
  let mut sensitive_check = Fields::new();
  sensitive_check
    .mark_sensitive("X-Api-Key")
    .expect("mark hyphenated");
  sensitive_check
    .append("X_Api_Key", "plain")
    .expect("underscore variant");
  sensitive_check
    .append("X-Api-Key", "secret")
    .expect("hyphen variant");
  sensitive_check
    .append("Proxy_Authorization", "plain")
    .expect("underscore proxy-auth");
  sensitive_check
    .append("Set_Cookie", "plain")
    .expect("underscore set-cookie");
  for line in sensitive_check.iter() {
    assert_eq!(
      line.is_sensitive(),
      line.name() == "x-api-key",
      "unexpected underscore aliasing for {}",
      line.name()
    );
  }

  // HeadBuilder preserves the same distinction for both HTTP/1.1 and HTTP/2.
  for version in [Version::Http11, Version::H2] {
    let mut builder = HeadBuilder::new(version);
    builder.method(b"GET");
    builder.scheme(b"https");
    builder.authority(b"example.com");
    builder.path(b"/");
    builder.field(b"X_Forwarded_For", b"10.0.0.1", false);
    builder.field(b"X-Forwarded-For", b"198.51.100.7", false);
    let head = builder.request().expect("valid head");
    assert_eq!(
      head.fields().get("x_forwarded_for"),
      Some(b"10.0.0.1".as_slice())
    );
    assert_eq!(
      head.fields().get("x-forwarded-for"),
      Some(b"198.51.100.7".as_slice())
    );
    assert_eq!(head.fields().get("HTTP_X_FORWARDED_FOR"), None);
  }
}

#[test]
fn pool_idle_timeout_clamps_extreme_hints_without_overflow() {
  let limits = PoolLimits::default().with_max_connections_per_origin(4);
  let now = Instant::now();

  // 1. Finite configured idle_time clamps peer Duration::MAX hint instead of overflowing or
  // extending connection lifetime.
  let idle_limit = Duration::from_secs(60);
  let mut bounded: Pool<u32, NoShared, u32> = Pool::new(limits, Some(idle_limit), true);
  checkout_exclusive(&mut bounded, now, 1);
  assert_eq!(bounded.park(now, 1, Some(Duration::MAX), |_, _| {}), None);
  assert_eq!(bounded.idle(), 1);
  assert_eq!(bounded.deadline(), Some(now + idle_limit));
  assert_eq!(
    bounded.expire(now + Duration::from_secs(59), |_, _| {}),
    None
  );
  assert_eq!(bounded.expire(now + idle_limit, |_, _| {}), Some(1));
  assert!(bounded.is_empty());

  // 2. Unbounded configured idle_time (None) with peer Duration::MAX hint uses checked addition
  // and never panics on Instant overflow.
  let mut unbounded: Pool<u32, NoShared, u32> = Pool::new(limits, None, true);
  checkout_exclusive(&mut unbounded, now, 10);
  assert_eq!(
    unbounded.park(now, 10, Some(Duration::MAX), |_, _| {}),
    None
  );
  assert_eq!(unbounded.idle(), 1);
  assert_eq!(
    unbounded.deadline(),
    now.checked_add(Duration::MAX.saturating_sub(Duration::from_secs(1)))
  );

  // 3. Configured idle_time = Some(Duration::MAX) with None, Duration::MAX, and finite hints.
  let mut max_idle: Pool<u32, NoShared, u32> = Pool::new(limits, Some(Duration::MAX), true);
  checkout_exclusive(&mut max_idle, now, 20);
  assert_eq!(max_idle.park(now, 20, None, |_, _| {}), None);
  assert_eq!(max_idle.deadline(), now.checked_add(Duration::MAX));

  checkout_exclusive(&mut max_idle, now, 21);
  assert_eq!(max_idle.park(now, 21, Some(Duration::MAX), |_, _| {}), None);
  assert_eq!(max_idle.idle(), 2);

  checkout_exclusive(&mut max_idle, now, 22);
  assert_eq!(
    max_idle.park(now, 22, Some(Duration::from_secs(30)), |_, _| {}),
    None
  );
  // A finite peer hint still shortens the deadline (minus the 1s safety margin).
  let expected_short = now + Duration::from_secs(29);
  assert_eq!(max_idle.deadline(), Some(expected_short));
  assert_eq!(max_idle.expire(expected_short, |_, _| {}), Some(22));
  assert_eq!(max_idle.idle(), 2);

  // 4. Sub-margin and zero peer hints saturate cleanly without underflow panic and refuse idling.
  for (conn, hint) in [
    (30, Duration::ZERO),
    (31, Duration::from_millis(500)),
    (32, Duration::from_secs(1)),
  ] {
    let mut p: Pool<u32, NoShared, u32> = Pool::new(limits, Some(Duration::MAX), true);
    checkout_exclusive(&mut p, now, conn);
    assert_eq!(p.park(now, conn, Some(hint), |_, _| {}), Some(conn));
    assert_eq!(p.idle(), 0);
    assert_eq!(p.deadline(), None);
  }

  // 5. Abandoned dial with idle_time = Some(Duration::MAX) computes idle_until without panicking.
  let mut abandoned: Pool<u32, NoShared, u32> = Pool::new(limits, Some(Duration::MAX), true);
  let want = Want::new().with_fresh(true);
  assert_eq!(abandoned.checkout(now, want), Checkout::Go(Go::Dial));
  let mut settled = abandoned.dialed(now, want, None, Dialed::Exclusive(40), |_, _| {});
  assert_eq!(settled.next(), None);
  assert_eq!(abandoned.idle(), 1);
  assert_eq!(abandoned.deadline(), now.checked_add(Duration::MAX));
}
