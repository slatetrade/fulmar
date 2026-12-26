//! Redirect rules and end-to-end async redirect loop tests over `http-sim`.

use crate::{
  ErrorKind, Method, Origin, Request, Response, RetryClass, StatusCode,
  redirect::{RedirectDecision, decide, snapshot_async},
};

#[test]
fn decide_most_zero_returns_response() {
  let req = Request::get("http://a/start").unwrap();
  let origin = Origin::parse("http://a/start").unwrap();
  let saved = snapshot_async(&req, &origin);
  let resp = Response::new(StatusCode::FOUND)
    .with_field("location", "/next")
    .unwrap();
  match decide(saved, resp, 0, 0) {
    RedirectDecision::Return(returned) => {
      assert_eq!(returned.status(), StatusCode::FOUND);
    }
    RedirectDecision::Follow(_) | RedirectDecision::Fail(_) => {
      panic!("expected Return when most == 0");
    }
  }
}

#[test]
fn decide_updates_options_and_clears_after_refusal() {
  // POST -> 303 -> GET marks repeatable, drops expect-continue, and clears after_refusal.
  let mut req = Request::post("http://a/submit")
    .unwrap()
    .with_expect_continue(true)
    .with_retry(true)
    .with_body("payload");
  req.options_mut().set_after_refusal(true);
  let origin = Origin::parse("http://a/submit").unwrap();
  let saved = snapshot_async(&req, &origin);
  let resp = Response::new(StatusCode::SEE_OTHER)
    .with_field("location", "/result")
    .unwrap();
  match decide(saved, resp, 0, 3) {
    RedirectDecision::Follow(next) => {
      assert_eq!(next.request.head().method(), &Method::GET);
      assert!(next.request.options().is_idempotent());
      assert!(!next.request.options().expects_continue());
      assert!(!next.request.options().after_refusal());
      assert!(next.request.options().retries());
      assert_eq!(next.uri, "http://a/result");
    }
    RedirectDecision::Return(_) | RedirectDecision::Fail(_) => {
      panic!("expected Follow for 303");
    }
  }

  // POST -> 307 -> POST preserves idempotence and expect-continue, still clears after_refusal.
  let mut req = Request::post("http://a/submit")
    .unwrap()
    .with_expect_continue(true)
    .with_idempotent(false)
    .with_body("payload");
  req.options_mut().set_after_refusal(true);
  let saved = snapshot_async(&req, &origin);
  let resp = Response::new(StatusCode::TEMPORARY_REDIRECT)
    .with_field("location", "/again")
    .unwrap();
  match decide(saved, resp, 0, 3) {
    RedirectDecision::Follow(next) => {
      assert_eq!(next.request.head().method(), &Method::POST);
      assert!(!next.request.options().is_idempotent());
      assert!(next.request.options().expects_continue());
      assert!(!next.request.options().after_refusal());
      assert_eq!(next.uri, "http://a/again");
    }
    RedirectDecision::Return(_) | RedirectDecision::Fail(_) => {
      panic!("expected Follow for 307");
    }
  }

  // Hitting `followed >= most` returns TooManyRedirects with RetryClass::Unknown and the 3xx head.
  let req = Request::get("http://a/1").unwrap();
  let saved = snapshot_async(&req, &origin);
  let resp = Response::new(StatusCode::FOUND)
    .with_field("location", "/2")
    .unwrap();
  match decide(saved, resp, 2, 2) {
    RedirectDecision::Fail(err) => {
      assert_eq!(err.kind(), ErrorKind::TooManyRedirects);
      assert_eq!(err.retry_class(), RetryClass::Unknown);
      assert_eq!(
        err.head().map(crate::ResponseHead::status),
        Some(StatusCode::FOUND)
      );
    }
    RedirectDecision::Return(_) | RedirectDecision::Follow(_) => {
      panic!("expected TooManyRedirects");
    }
  }
}

#[cfg(feature = "tokio")]
mod sim_redirect {
  use crate::{
    ClientOptions, ConnectInfo, Error, ErrorKind, Fields, Origin, Request, Response, RetryClass,
    SendError, Version, client::Client, wire::Wire,
  };
  use agnostic_lite::tokio::TokioRuntime;
  use fulmar_h1::{ClientOptions as H1ClientOptions, H1Connection};
  use fulmar_net::{
    Change, ClientPool, Established, Home, Lease, NetStream, Protocol, SharedConnection,
  };
  use fulmar_proto::pool::Shared;
  use http_sim::{End, Plan, Script};
  use std::{
    collections::{HashMap, VecDeque},
    future::Future,
    pin::Pin,
    sync::{
      Arc, Mutex,
      atomic::{AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
  };

  type TokioNet = agnostic_net::tokio::Net;
  type TokioTcp = <TokioNet as agnostic_net::Net>::TcpStream;

  #[derive(Clone)]
  pub(super) enum NoShared {}

  impl Shared for NoShared {
    fn version(&self) -> Version {
      match *self {}
    }

    fn is_open(&self) -> bool {
      match *self {}
    }

    fn free_streams(&self) -> usize {
      match *self {}
    }

    fn queued(&self) -> usize {
      match *self {}
    }
  }

  impl SharedConnection for NoShared {
    fn poll_change(&self, _cx: &mut Context<'_>) -> Poll<Change> {
      match *self {}
    }
  }

  pub(super) struct OriginWire {
    dials: Arc<AtomicUsize>,
    dialed: Arc<Mutex<Vec<Origin>>>,
    routes: Mutex<HashMap<Origin, VecDeque<End>>>,
    h1_opts: H1ClientOptions,
  }

  impl OriginWire {
    pub(super) fn new(options: &ClientOptions) -> Self {
      Self {
        dials: Arc::new(AtomicUsize::new(0)),
        dialed: Arc::new(Mutex::new(Vec::new())),
        routes: Mutex::new(HashMap::new()),
        h1_opts: H1ClientOptions::new()
          .with_limits(*options.limits())
          .with_timeouts(*options.timeouts()),
      }
    }

    pub(super) fn add_script(
      &self,
      origin: &str,
      seed: u64,
      plan: Plan,
      answers: Vec<Vec<u8>>,
    ) -> tokio::task::JoinHandle<Vec<Vec<u8>>> {
      let (c, s) = http_sim::link(seed, plan);
      let mut script = Script::new(s);
      for ans in answers {
        script = script.answer(ans);
      }
      let handle = tokio::spawn(script.run());
      let key = Origin::parse(origin).unwrap();
      self
        .routes
        .lock()
        .unwrap()
        .entry(key)
        .or_default()
        .push_back(c);
      handle
    }

    pub(super) fn dials(&self) -> Arc<AtomicUsize> {
      Arc::clone(&self.dials)
    }

    pub(super) fn dialed(&self) -> Arc<Mutex<Vec<Origin>>> {
      Arc::clone(&self.dialed)
    }
  }

  impl Protocol for OriginWire {
    type Exclusive = H1Connection<TokioNet, Home<Self>>;
    type Shared = NoShared;

    fn connect(
      &self,
      to: &Origin,
      _at_most: Version,
    ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
      self.dials.fetch_add(1, Ordering::SeqCst);
      self.dialed.lock().unwrap().push(to.clone());
      let end = self
        .routes
        .lock()
        .unwrap()
        .get_mut(to)
        .and_then(VecDeque::pop_front);
      let opts = self.h1_opts.clone();
      Box::pin(async move {
        let Some(end) = end else {
          return Err(Error::new(ErrorKind::Connect, RetryClass::Unprocessed));
        };
        let stream = NetStream::<TokioTcp>::boxed(end, ConnectInfo::new(None));
        Ok(Established::Exclusive(H1Connection::new(stream, &opts)))
      })
    }

    fn only_exclusive(&self, _to: &Origin) -> bool {
      true
    }
  }

  impl Wire for OriginWire {
    type Runtime = TokioRuntime;

    async fn exchange(
      lease: Lease<Self>,
      request: Request,
      total: Option<Instant>,
    ) -> Result<Response, SendError> {
      match lease {
        Lease::Exclusive { connection, home } => {
          connection.send_request(home, request, total).await
        }
        Lease::Shared { connection, .. } => match connection {},
      }
    }
  }

  pub(super) fn make_client(wire: OriginWire, options: ClientOptions) -> Client<OriginWire> {
    let (_dial, pool_limits, _limits, timeouts, config) = options.validate_and_split().unwrap();
    let pool = ClientPool::new(wire, pool_limits, &timeouts);
    Client::new(pool, config)
  }

  pub(super) fn plain_options() -> ClientOptions {
    #[cfg(feature = "decompress")]
    {
      ClientOptions::new().with_decompress(false)
    }
    #[cfg(not(feature = "decompress"))]
    {
      ClientOptions::new()
    }
  }

  pub(super) fn ok_response(body: &str) -> Vec<u8> {
    format!(
      "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{body}",
      body.len()
    )
    .into_bytes()
  }

  pub(super) fn redirect_response(status: u16, location: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = format!(
      "HTTP/1.1 {status} Redirect\r\ncontent-length: {}\r\nlocation: ",
      body.len()
    )
    .into_bytes();
    out.extend_from_slice(location);
    out.extend_from_slice(b"\r\n\r\n");
    out.extend_from_slice(body);
    out
  }

  pub(super) fn secret_options() -> ClientOptions {
    let mut defaults = Fields::new();
    defaults
      .append("x-default-secret", "def-secret-999")
      .unwrap();
    defaults.mark_sensitive("x-default-secret").unwrap();
    defaults.append("x-default-public", "def-pub-111").unwrap();
    plain_options()
      .with_redirects(10)
      .with_default_fields(defaults)
  }

  pub(super) fn request_with_secrets(uri: &str) -> Request {
    let mut req = Request::get(uri)
      .unwrap()
      .with_field("authorization", "Bearer auth-secret-111")
      .unwrap()
      .with_field("cookie", "sid=cookie-secret-222")
      .unwrap()
      .with_field("proxy-authorization", "Basic cHJveHktc2VjcmV0LTMzMw==")
      .unwrap()
      .with_field("x-api-key", "api-secret-444")
      .unwrap()
      .with_field("x-trace", "trace-public-555")
      .unwrap();
    req
      .head_mut()
      .fields_mut()
      .mark_sensitive("x-api-key")
      .unwrap();
    req
  }

  pub(super) fn assert_has_all_secrets(raw: &[u8], label: &str) {
    let text = String::from_utf8_lossy(raw);
    let lower = text.to_ascii_lowercase();
    for needle in [
      "authorization: bearer auth-secret-111\r\n",
      "cookie: sid=cookie-secret-222\r\n",
      "proxy-authorization: basic chjvehktc2vjcmv0ltmzmw==\r\n",
      "x-api-key: api-secret-444\r\n",
      "x-default-secret: def-secret-999\r\n",
      "x-trace: trace-public-555\r\n",
      "x-default-public: def-pub-111\r\n",
    ] {
      assert!(
        lower.contains(needle),
        "{label}: expected `{needle}` in request:\n{text}"
      );
    }
    assert_eq!(
      lower.matches("x-default-public: def-pub-111\r\n").count(),
      1,
      "{label}: default public header duplicated:\n{text}"
    );
  }

  pub(super) fn assert_has_no_secrets(raw: &[u8], label: &str) {
    let text = String::from_utf8_lossy(raw);
    let lower = text.to_ascii_lowercase();
    for forbidden in [
      "authorization",
      "cookie",
      "proxy-authorization",
      "x-api-key",
      "x-default-secret",
      "auth-secret-111",
      "cookie-secret-222",
      "chjvehktc2vjcmv0ltmzmw==",
      "api-secret-444",
      "def-secret-999",
    ] {
      assert!(
        !lower.contains(forbidden),
        "{label}: secret `{forbidden}` leaked into request:\n{text}"
      );
    }
    assert_eq!(
      lower.matches("x-trace: trace-public-555\r\n").count(),
      1,
      "{label}: non-sensitive header missing or duplicated:\n{text}"
    );
    assert_eq!(
      lower.matches("x-default-public: def-pub-111\r\n").count(),
      1,
      "{label}: non-sensitive default header missing or duplicated:\n{text}"
    );
  }

  #[cfg(feature = "decompress")]
  pub(super) fn gzip_encode(data: &[u8]) -> Vec<u8> {
    let mut crc = 0xffff_ffffu32;
    for &b in data {
      crc ^= u32::from(b);
      for _ in 0..8 {
        let mask = (crc & 1).wrapping_neg();
        crc = (crc >> 1) ^ (0xedb8_8320 & mask);
      }
    }
    crc = !crc;
    let deflated = miniz_oxide::deflate::compress_to_vec(data, 6);
    let mut out = Vec::with_capacity(10 + deflated.len() + 8);
    out.extend_from_slice(&[0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0xff]);
    out.extend_from_slice(&deflated);
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out
  }
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn where_a_location_leads() {
  use http_sim::Plan;
  use sim_redirect::*;

  let base_url = "http://a/b/c/d;p?q";

  struct LocationCase {
    loc: &'static str,
    expected_uri: &'static str,
    target_origin: &'static str,
    expected_host: &'static str,
    expected_target: &'static str,
  }

  // RFC 3986 §5.4 table plus absolute HTTPS with port and percent-encoded slash.
  let valid_cases = [
    LocationCase {
      loc: "g",
      expected_uri: "http://a/b/c/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g",
    },
    LocationCase {
      loc: "./g",
      expected_uri: "http://a/b/c/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g",
    },
    LocationCase {
      loc: "g/",
      expected_uri: "http://a/b/c/g/",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g/",
    },
    LocationCase {
      loc: "/g",
      expected_uri: "http://a/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/g",
    },
    LocationCase {
      loc: "//g",
      expected_uri: "http://g/",
      target_origin: "http://g",
      expected_host: "g",
      expected_target: "/",
    },
    LocationCase {
      loc: "?y",
      expected_uri: "http://a/b/c/d;p?y",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/d;p?y",
    },
    LocationCase {
      loc: "g?y",
      expected_uri: "http://a/b/c/g?y",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g?y",
    },
    LocationCase {
      loc: "g?y#s",
      expected_uri: "http://a/b/c/g?y",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/g?y",
    },
    LocationCase {
      loc: "",
      expected_uri: "http://a/b/c/d;p?q",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/c/d;p?q",
    },
    LocationCase {
      loc: "../g",
      expected_uri: "http://a/b/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/b/g",
    },
    LocationCase {
      loc: "../../../g",
      expected_uri: "http://a/g",
      target_origin: "http://a",
      expected_host: "a",
      expected_target: "/g",
    },
    LocationCase {
      loc: "https://b:8443/x%2Fy",
      expected_uri: "https://b:8443/x%2Fy",
      target_origin: "https://b:8443",
      expected_host: "b:8443",
      expected_target: "/x%2Fy",
    },
  ];

  for (idx, case) in valid_cases.iter().enumerate() {
    let LocationCase {
      loc,
      expected_uri,
      target_origin,
      expected_host,
      expected_target,
    } = *case;
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let dialed = wire.dialed();
    let r302 = redirect_response(302, loc.as_bytes(), b"");

    let (srv_a, srv_other) = if target_origin == "http://a" {
      let a = wire.add_script(
        "http://a",
        10 + idx as u64,
        Plan::new(),
        vec![r302, ok_response("ok")],
      );
      (a, None)
    } else {
      let a = wire.add_script("http://a", 10 + idx as u64, Plan::new(), vec![r302]);
      let b = wire.add_script(
        target_origin,
        100 + idx as u64,
        Plan::new(),
        vec![ok_response("ok")],
      );
      (a, Some(b))
    };

    let client = make_client(wire, opts);
    let resp = client
      .send_request(Request::get(base_url).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "location `{loc}`");
    assert_eq!(
      resp.redirected_to(),
      Some(expected_uri),
      "redirected_to mismatch for `{loc}`"
    );
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    drop(client);

    let reqs_a = srv_a.await.unwrap();
    let second = if let Some(b) = srv_other {
      assert_eq!(reqs_a.len(), 1);
      let reqs_b = b.await.unwrap();
      assert_eq!(reqs_b.len(), 1);
      assert_eq!(
        *dialed.lock().unwrap(),
        vec![
          Origin::parse("http://a").unwrap(),
          Origin::parse(target_origin).unwrap()
        ]
      );
      reqs_b[0].clone()
    } else {
      assert_eq!(reqs_a.len(), 2);
      reqs_a[1].clone()
    };

    let expected_wire = format!("GET {expected_target} HTTP/1.1\r\nhost: {expected_host}\r\n\r\n");
    assert_eq!(
      String::from_utf8(second).unwrap(),
      expected_wire,
      "wire mismatch for location `{loc}`"
    );
  }

  // Invalid or unfollowable `location` headers return the 302 as-is with its body.
  let unfollowable_replies: Vec<(&str, Vec<u8>)> = vec![
    ("ftp", redirect_response(302, b"ftp://a/x", b"keep-302")),
    (
      "javascript",
      redirect_response(302, b"javascript:alert(1)", b"keep-302"),
    ),
    (
      "userinfo",
      redirect_response(302, b"http://u:p@a/x", b"keep-302"),
    ),
    (
      "raw-high-byte",
      redirect_response(302, b"/caf\x80", b"keep-302"),
    ),
    (
      "utf8-high-byte",
      redirect_response(302, b"/caf\xc3\xa9", b"keep-302"),
    ),
    (
      "two-locations",
      b"HTTP/1.1 302 Found\r\nlocation: /one\r\nlocation: /two\r\ncontent-length: 8\r\n\r\nkeep-302"
        .to_vec(),
    ),
    (
      "no-location",
      b"HTTP/1.1 302 Found\r\ncontent-length: 8\r\n\r\nkeep-302".to_vec(),
    ),
    ("status-300", redirect_response(300, b"/choice", b"keep-302")),
    ("status-305", redirect_response(305, b"/proxy", b"keep-302")),
  ];

  for (idx, (label, reply)) in unfollowable_replies.into_iter().enumerate() {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let dials = wire.dials();
    let srv = wire.add_script("http://a", 200 + idx as u64, Plan::new(), vec![reply]);
    let client = make_client(wire, opts);

    let resp = client
      .send_request(Request::get(base_url).unwrap())
      .await
      .unwrap();
    let expected_status = match label {
      "status-300" => StatusCode::MULTIPLE_CHOICES,
      "status-305" => StatusCode::USE_PROXY,
      _ => StatusCode::FOUND,
    };
    assert_eq!(resp.status(), expected_status, "{label}");
    assert_eq!(resp.redirected_to(), None, "{label}");
    assert_eq!(
      resp.into_body().collect(64).await.unwrap(),
      b"keep-302",
      "{label}"
    );
    drop(client);
    assert_eq!(
      dials.load(std::sync::atomic::Ordering::SeqCst),
      1,
      "{label}"
    );
    assert_eq!(srv.await.unwrap().len(), 1, "{label}");
  }

  // Two-hop resolution: each relative Location resolves against the request just answered,
  // never against the first URI of the chain.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv_a = wire.add_script(
      "http://a",
      301,
      Plan::new(),
      vec![
        redirect_response(302, b"/x/y/z", b""),
        redirect_response(302, b"w", b""),
        ok_response("two-hop"),
      ],
    );
    let client = make_client(wire, opts);
    let resp = client
      .send_request(Request::get(base_url).unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://a/x/y/w"));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"two-hop");
    drop(client);

    let reqs = srv_a.await.unwrap();
    assert_eq!(reqs.len(), 3);
    assert_eq!(
      String::from_utf8(reqs[1].clone()).unwrap(),
      "GET /x/y/z HTTP/1.1\r\nhost: a\r\n\r\n"
    );
    assert_eq!(
      String::from_utf8(reqs[2].clone()).unwrap(),
      "GET /x/y/w HTTP/1.1\r\nhost: a\r\n\r\n"
    );
  }

  // Cross-origin two-hop resolution: relative hop 2 resolves against hop 1's new origin and path.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv_a = wire.add_script(
      "http://a",
      302,
      Plan::new(),
      vec![redirect_response(302, b"https://b:8443/sub/item", b"")],
    );
    let srv_b = wire.add_script(
      "https://b:8443",
      303,
      Plan::new(),
      vec![
        redirect_response(302, b"next", b""),
        ok_response("cross-two-hop"),
      ],
    );
    let client = make_client(wire, opts);
    let resp = client
      .send_request(Request::get("http://a/dir/start").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("https://b:8443/sub/next"));
    assert_eq!(
      resp.into_body().collect(64).await.unwrap(),
      b"cross-two-hop"
    );
    drop(client);

    assert_eq!(srv_a.await.unwrap().len(), 1);
    let reqs_b = srv_b.await.unwrap();
    assert_eq!(reqs_b.len(), 2);
    assert_eq!(
      String::from_utf8(reqs_b[1].clone()).unwrap(),
      "GET /sub/next HTTP/1.1\r\nhost: b:8443\r\n\r\n"
    );
  }
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn no_secret_reaches_another_origin() {
  use http_sim::Plan;
  use sim_redirect::*;

  // Subcases 1 and 2: chain A -> A -> B -> A where B differs in host or only in port.
  let roundtrip_cases: &[(&str, &str, &str)] = &[
    ("different-host", "http://a:8080", "http://b:8080"),
    ("different-port", "http://a:8080", "http://a:8081"),
  ];

  for (idx, &(label, origin_a, origin_b)) in roundtrip_cases.iter().enumerate() {
    let opts = secret_options();
    let wire = OriginWire::new(&opts);
    let loc_b = format!("{origin_b}/hop3");
    let loc_back = format!("{origin_a}/hop4");
    let srv_a = wire.add_script(
      origin_a,
      400 + idx as u64,
      Plan::new(),
      vec![
        redirect_response(302, b"/hop2", b""),
        redirect_response(302, loc_b.as_bytes(), b""),
        ok_response("back-at-a"),
      ],
    );
    let srv_b = wire.add_script(
      origin_b,
      410 + idx as u64,
      Plan::new(),
      vec![redirect_response(302, loc_back.as_bytes(), b"")],
    );

    let client = make_client(wire, opts);
    let resp = client
      .send_request(request_with_secrets(&format!("{origin_a}/hop1")))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "{label}");
    assert_eq!(resp.redirected_to(), Some(loc_back.as_str()), "{label}");
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"back-at-a");
    drop(client);

    let reqs_a = srv_a.await.unwrap();
    let reqs_b = srv_b.await.unwrap();
    assert_eq!(reqs_a.len(), 3, "{label}: expected 3 requests on A");
    assert_eq!(reqs_b.len(), 1, "{label}: expected 1 request on B");

    assert_has_all_secrets(&reqs_a[0], &format!("{label} A#1"));
    assert_has_all_secrets(&reqs_a[1], &format!("{label} A#2"));
    assert_has_no_secrets(&reqs_b[0], &format!("{label} B"));
    assert_has_no_secrets(&reqs_a[2], &format!("{label} A#3 (return)"));
  }

  // Subcase 3: B differs ONLY in scheme (same host and port: http://a:8080 -> https://a:8080).
  // Upgrading http -> https drops every secret; an attempted return https -> http is refused.
  {
    let opts = secret_options();
    let wire = OriginWire::new(&opts);
    let srv_http = wire.add_script(
      "http://a:8080",
      420,
      Plan::new(),
      vec![
        redirect_response(302, b"/hop2", b""),
        redirect_response(302, b"https://a:8080/hop3", b""),
      ],
    );
    let srv_https = wire.add_script(
      "https://a:8080",
      421,
      Plan::new(),
      vec![
        redirect_response(302, b"/hop4", b""),
        redirect_response(302, b"http://a:8080/downgrade", b"stopped"),
      ],
    );

    let client = make_client(wire, opts);
    let resp = client
      .send_request(request_with_secrets("http://a:8080/hop1"))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.redirected_to(), Some("https://a:8080/hop4"));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"stopped");
    drop(client);

    let reqs_http = srv_http.await.unwrap();
    let reqs_https = srv_https.await.unwrap();
    assert_eq!(reqs_http.len(), 2);
    assert_eq!(reqs_https.len(), 2);
    assert_has_all_secrets(&reqs_http[0], "scheme-only A#1");
    assert_has_all_secrets(&reqs_http[1], "scheme-only A#2");
    assert_has_no_secrets(&reqs_https[0], "scheme-only B#1");
    assert_has_no_secrets(&reqs_https[1], "scheme-only B#2");
  }
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn a_body_goes_again_or_not() {
  use crate::{Body, Bytes};
  use http_sim::Plan;
  use sim_redirect::*;

  // 1. 307 and 308 with a known body: method and body go again with content-type intact.
  for (idx, status) in [307u16, 308u16].into_iter().enumerate() {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv = wire.add_script(
      "http://a",
      500 + idx as u64,
      Plan::new(),
      vec![
        redirect_response(status, b"/target", b""),
        ok_response("replayed"),
      ],
    );
    let client = make_client(wire, opts);

    let req = Request::post("http://a/start")
      .unwrap()
      .with_field("content-type", "text/plain")
      .unwrap()
      .with_body("hello-body");
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK, "status {status}");
    assert_eq!(resp.redirected_to(), Some("http://a/target"));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"replayed");
    drop(client);

    let reqs = srv.await.unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
      String::from_utf8(reqs[1].clone()).unwrap(),
      "POST /target HTTP/1.1\r\nhost: a\r\ncontent-length: 10\r\ncontent-type: text/plain\r\n\r\nhello-body"
    );
  }

  // 2. 307 and 308 with a streaming body: the 307/308 is returned as the answer.
  for (idx, status) in [307u16, 308u16].into_iter().enumerate() {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv = wire.add_script(
      "http://a",
      510 + idx as u64,
      Plan::new(),
      vec![redirect_response(status, b"/target", b"stream-stopped")],
    );
    let client = make_client(wire, opts);

    let (mut tx, body) = Body::channel(64);
    let producer = tokio::spawn(async move {
      tx.send(Bytes::from(b"streamed-data".to_vec()))
        .await
        .unwrap();
      tx.finish(None);
    });
    let req = Request::post("http://a/start")
      .unwrap()
      .with_field("content-type", "application/octet-stream")
      .unwrap()
      .with_body(body);
    let resp = client.send_request(req).await.unwrap();
    producer.await.unwrap();
    assert_eq!(resp.status().code(), status);
    assert_eq!(resp.redirected_to(), None);
    assert_eq!(
      resp.into_body().collect(64).await.unwrap(),
      b"stream-stopped"
    );
    drop(client);
    assert_eq!(srv.await.unwrap().len(), 1);
  }

  // 3. 303 with a known body (and Expect: 100-continue) becomes GET with no body, no
  //    content-type, and no Expect.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv = wire.add_script(
      "http://a",
      520,
      Plan::new(),
      vec![
        redirect_response(303, b"/done", b""),
        ok_response("see-other-known"),
      ],
    );
    let client = make_client(wire, opts);

    let req = Request::post("http://a/start")
      .unwrap()
      .with_field("content-type", "text/plain")
      .unwrap()
      .with_expect_continue(true)
      .with_body("drop-me");
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://a/done"));
    assert_eq!(
      resp.into_body().collect(64).await.unwrap(),
      b"see-other-known"
    );
    drop(client);

    let reqs = srv.await.unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
      String::from_utf8(reqs[1].clone()).unwrap(),
      "GET /done HTTP/1.1\r\nhost: a\r\n\r\n"
    );
  }

  // 4. 303 with a streaming body also becomes GET with no body.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv = wire.add_script(
      "http://a",
      521,
      Plan::new(),
      vec![
        redirect_response(303, b"/done", b""),
        ok_response("see-other-stream"),
      ],
    );
    let client = make_client(wire, opts);

    let (mut tx, body) = Body::channel(64);
    let producer = tokio::spawn(async move {
      tx.send(Bytes::from(b"streamed-drop".to_vec()))
        .await
        .unwrap();
      tx.finish(None);
    });
    let req = Request::post("http://a/start")
      .unwrap()
      .with_field("content-type", "text/plain")
      .unwrap()
      .with_body(body);
    let resp = client.send_request(req).await.unwrap();
    producer.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://a/done"));
    assert_eq!(
      resp.into_body().collect(64).await.unwrap(),
      b"see-other-stream"
    );
    drop(client);

    let reqs = srv.await.unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
      String::from_utf8(reqs[1].clone()).unwrap(),
      "GET /done HTTP/1.1\r\nhost: a\r\n\r\n"
    );
  }

  // 5. POST on 301 becomes GET without body or content-type (for both known and stream bodies),
  //    while PUT on 301 stays PUT with its known body.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv = wire.add_script(
      "http://a",
      530,
      Plan::new(),
      vec![
        redirect_response(301, b"/moved", b""),
        ok_response("post-301"),
      ],
    );
    let client = make_client(wire, opts);

    let req = Request::post("http://a/old")
      .unwrap()
      .with_field("content-type", "application/json")
      .unwrap()
      .with_body("{}");
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://a/moved"));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"post-301");
    drop(client);

    let reqs = srv.await.unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
      String::from_utf8(reqs[1].clone()).unwrap(),
      "GET /moved HTTP/1.1\r\nhost: a\r\n\r\n"
    );
  }

  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv = wire.add_script(
      "http://a",
      532,
      Plan::new(),
      vec![
        redirect_response(301, b"/moved-stream", b""),
        ok_response("post-301-stream"),
      ],
    );
    let client = make_client(wire, opts);

    let (mut tx, body) = Body::channel(64);
    let producer = tokio::spawn(async move {
      tx.send(Bytes::from(b"streamed-301".to_vec()))
        .await
        .unwrap();
      tx.finish(None);
    });
    let req = Request::post("http://a/old")
      .unwrap()
      .with_field("content-type", "application/json")
      .unwrap()
      .with_body(body);
    let resp = client.send_request(req).await.unwrap();
    producer.await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://a/moved-stream"));
    assert_eq!(
      resp.into_body().collect(64).await.unwrap(),
      b"post-301-stream"
    );
    drop(client);

    let reqs = srv.await.unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
      String::from_utf8(reqs[1].clone()).unwrap(),
      "GET /moved-stream HTTP/1.1\r\nhost: a\r\n\r\n"
    );
  }

  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv = wire.add_script(
      "http://a",
      531,
      Plan::new(),
      vec![
        redirect_response(301, b"/moved", b""),
        ok_response("put-301"),
      ],
    );
    let client = make_client(wire, opts);

    let req = Request::put("http://a/old")
      .unwrap()
      .with_field("content-type", "text/plain")
      .unwrap()
      .with_body("put-data");
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"put-301");
    drop(client);

    let reqs = srv.await.unwrap();
    assert_eq!(reqs.len(), 2);
    assert_eq!(
      String::from_utf8(reqs[1].clone()).unwrap(),
      "PUT /moved HTTP/1.1\r\nhost: a\r\ncontent-length: 8\r\ncontent-type: text/plain\r\n\r\nput-data"
    );
  }
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn never_from_https_to_http() {
  use http_sim::Plan;
  use sim_redirect::*;
  use std::sync::atomic::Ordering;

  // https -> http is never followed: the 302 is returned with its body.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let dials = wire.dials();
    let srv_https = wire.add_script(
      "https://a",
      600,
      Plan::new(),
      vec![redirect_response(302, b"http://a/plain", b"stay-tls")],
    );
    let srv_http = wire.add_script("http://a", 601, Plan::new(), vec![ok_response("never")]);

    let client = make_client(wire, opts);
    let resp = client
      .send_request(Request::get("https://a/secure").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::FOUND);
    assert_eq!(resp.redirected_to(), None);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"stay-tls");
    drop(client);

    assert_eq!(dials.load(Ordering::SeqCst), 1);
    assert_eq!(srv_https.await.unwrap().len(), 1);
    assert!(srv_http.await.unwrap().is_empty());
  }

  // http -> https is followed, without any secrets.
  {
    let opts = secret_options();
    let wire = OriginWire::new(&opts);
    let srv_http = wire.add_script(
      "http://a",
      602,
      Plan::new(),
      vec![redirect_response(302, b"https://a/secure", b"")],
    );
    let srv_https = wire.add_script("https://a", 603, Plan::new(), vec![ok_response("upgraded")]);

    let client = make_client(wire, opts);
    let resp = client
      .send_request(request_with_secrets("http://a/start"))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("https://a/secure"));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"upgraded");
    drop(client);

    let reqs_http = srv_http.await.unwrap();
    let reqs_https = srv_https.await.unwrap();
    assert_eq!(reqs_http.len(), 1);
    assert_eq!(reqs_https.len(), 1);
    assert_has_all_secrets(&reqs_http[0], "http->https start");
    assert_has_no_secrets(&reqs_https[0], "http->https target");
  }
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn a_loop_ends() {
  use http_sim::Plan;
  use sim_redirect::*;

  for (idx, most) in [1u32, 10u32].into_iter().enumerate() {
    let expected_requests = (most as usize) + 1;
    let opts = plain_options().with_redirects(most);
    let wire = OriginWire::new(&opts);
    let answers: Vec<Vec<u8>> = (0..expected_requests)
      .map(|_| {
        b"HTTP/1.1 302 Found\r\nlocation: /loop\r\nx-hop: again\r\ncontent-length: 4\r\n\r\nloop"
          .to_vec()
      })
      .collect();
    let srv = wire.add_script("http://a", 700 + idx as u64, Plan::new(), answers);
    let client = make_client(wire, opts);

    let send_err = client
      .send_request(Request::get("http://a/loop").unwrap())
      .await
      .unwrap_err();
    let (err, returned) = send_err.into_parts();
    assert_eq!(err.kind(), ErrorKind::TooManyRedirects, "most={most}");
    assert_eq!(err.retry_class(), RetryClass::Unknown, "most={most}");
    assert!(returned.is_none(), "most={most}");
    let head = err.head().expect("302 head attached");
    assert_eq!(head.status(), StatusCode::FOUND);
    assert_eq!(head.fields().get("x-hop"), Some(b"again".as_slice()));
    drop(client);

    let reqs = srv.await.unwrap();
    assert_eq!(
      reqs.len(),
      expected_requests,
      "most={most} must send {expected_requests} requests"
    );
  }
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn nothing_happens_by_itself() {
  use crate::ClientOptions;
  use http_sim::Plan;
  use sim_redirect::*;
  use std::sync::atomic::Ordering;

  let opts = ClientOptions::new();
  assert_eq!(opts.redirects(), 0);
  let wire = OriginWire::new(&opts);
  let dials = wire.dials();
  let srv = wire.add_script(
    "http://a",
    800,
    Plan::new(),
    vec![redirect_response(302, b"/next", b"no-follow")],
  );
  let client = make_client(wire, opts);

  let resp = client
    .send_request(Request::get("http://a/start").unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::FOUND);
  assert_eq!(resp.redirected_to(), None);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"no-follow");
  drop(client);

  assert_eq!(dials.load(Ordering::SeqCst), 1);
  assert_eq!(srv.await.unwrap().len(), 1);
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn total_covers_the_chain() {
  use crate::{Phase, Timeouts};
  use agnostic_lite::tokio::TokioRuntime;
  use fulmar_net::LazyTimer;
  use http_sim::{Plan, Side};
  use sim_redirect::*;
  use std::{sync::atomic::Ordering, time::Duration};

  let limit = Duration::from_secs(10);
  let timeouts = Timeouts::client()
    .with_response_head(Some(Duration::from_secs(30)))
    .with_body(Some(Duration::from_secs(30)))
    .with_write(Some(Duration::from_secs(30)))
    .with_total(Some(limit));
  let opts = plain_options().with_redirects(5).with_timeouts(timeouts);

  let wire = OriginWire::new(&opts);
  let dials = wire.dials();
  let srv1 = wire.add_script(
    "http://s1",
    901,
    Plan::new().with_stall(Side::Right, 0, Duration::from_secs(3)),
    vec![redirect_response(302, b"http://s2/2", b"")],
  );
  let srv2 = wire.add_script(
    "http://s2",
    902,
    Plan::new().with_stall(Side::Right, 0, Duration::from_secs(3)),
    vec![redirect_response(302, b"http://s3/3", b"")],
  );
  let srv3 = wire.add_script(
    "http://s3",
    903,
    Plan::new().with_stall(Side::Right, 0, Duration::from_secs(20)),
    vec![ok_response("too-late")],
  );

  let client = make_client(wire, opts);
  let start = LazyTimer::<TokioRuntime>::now();
  let err = client
    .send_request(Request::get("http://s1/1").unwrap())
    .await
    .unwrap_err();
  let elapsed = LazyTimer::<TokioRuntime>::now().duration_since(start);

  assert_eq!(err.error().kind(), ErrorKind::Timeout(Phase::Total));
  assert_eq!(err.error().retry_class(), RetryClass::Unknown);
  assert_eq!(elapsed, limit);
  assert_eq!(dials.load(Ordering::SeqCst), 3);
  drop(client);

  assert_eq!(srv1.await.unwrap().len(), 1);
  assert_eq!(srv2.await.unwrap().len(), 1);
  assert_eq!(srv3.await.unwrap().len(), 1);
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn each_hop_has_its_retry() {
  use http_sim::{Plan, Side};
  use sim_redirect::*;
  use std::sync::atomic::Ordering;

  // Subcase 1: stale idle connections on BOTH hop 1 (origin A) and hop 2 (origin B) — each hop
  // gets its own single automatic retry.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let dials = wire.dials();

    let warm_a = b"GET /warm HTTP/1.1\r\nhost: a\r\n\r\n";
    let warm_b = b"GET /warm HTTP/1.1\r\nhost: b\r\n\r\n";

    let _stale_a = wire.add_script(
      "http://a",
      1001,
      Plan::new().with_close(Side::Left, (warm_a.len() + 1) as u64),
      vec![ok_response("wa")],
    );
    let fresh_a = wire.add_script(
      "http://a",
      1002,
      Plan::new(),
      vec![redirect_response(302, b"http://b/final", b"")],
    );
    let _stale_b = wire.add_script(
      "http://b",
      1003,
      Plan::new().with_close(Side::Left, (warm_b.len() + 1) as u64),
      vec![ok_response("wb")],
    );
    let fresh_b = wire.add_script(
      "http://b",
      1004,
      Plan::new(),
      vec![ok_response("retried-both")],
    );

    let client = make_client(wire, opts);

    // Warm up both pools so both hold a soon-to-be-stale idle connection.
    let wa = client
      .send_request(Request::get("http://a/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(wa.into_body().collect(64).await.unwrap(), b"wa");
    let wb = client
      .send_request(Request::get("http://b/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(wb.into_body().collect(64).await.unwrap(), b"wb");

    let resp = client
      .send_request(Request::get("http://a/start").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://b/final"));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"retried-both");
    assert_eq!(dials.load(Ordering::SeqCst), 4);
    drop(client);

    assert_eq!(fresh_a.await.unwrap().len(), 1);
    assert_eq!(fresh_b.await.unwrap().len(), 1);
  }

  // Subcase 2: an unmarked POST redirected via 303 to GET becomes repeatable, so hop 2 retries a
  // stale idle connection on the second origin.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let dials = wire.dials();

    let warm_b = b"GET /warm HTTP/1.1\r\nhost: b\r\n\r\n";
    let srv_a = wire.add_script(
      "http://a",
      1010,
      Plan::new(),
      vec![redirect_response(303, b"http://b/done", b"")],
    );
    let _stale_b = wire.add_script(
      "http://b",
      1011,
      Plan::new().with_close(Side::Left, (warm_b.len() + 1) as u64),
      vec![ok_response("wb")],
    );
    let fresh_b = wire.add_script(
      "http://b",
      1012,
      Plan::new(),
      vec![ok_response("post-303-retried")],
    );

    let client = make_client(wire, opts);
    let wb = client
      .send_request(Request::get("http://b/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(wb.into_body().collect(64).await.unwrap(), b"wb");

    let resp = client
      .send_request(Request::post("http://a/order").unwrap().with_body("item"))
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://b/done"));
    assert_eq!(
      resp.into_body().collect(64).await.unwrap(),
      b"post-303-retried"
    );
    assert_eq!(dials.load(Ordering::SeqCst), 3);
    drop(client);

    assert_eq!(srv_a.await.unwrap().len(), 1);
    assert_eq!(fresh_b.await.unwrap().len(), 1);
  }
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn the_connection_is_used_again() {
  use http_sim::Plan;
  use sim_redirect::*;
  use std::sync::atomic::Ordering;

  let opts = plain_options().with_redirects(5);
  let wire = OriginWire::new(&opts);
  let dials = wire.dials();
  let body_200 = [b'r'; 200];
  let srv = wire.add_script(
    "http://a",
    1100,
    Plan::new(),
    vec![
      redirect_response(302, b"/final", &body_200),
      ok_response("reused-conn"),
    ],
  );
  let client = make_client(wire, opts);

  let resp = client
    .send_request(Request::get("http://a/start").unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.redirected_to(), Some("http://a/final"));
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"reused-conn");
  assert_eq!(
    dials.load(Ordering::SeqCst),
    1,
    "expected the 302 body to drain and park the connection for reuse"
  );
  drop(client);

  let reqs = srv.await.unwrap();
  assert_eq!(reqs.len(), 2);
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn redirected_to_says_where() {
  use http_sim::Plan;
  use sim_redirect::*;

  // None (0 hops).
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let _srv = wire.add_script("http://a", 1200, Plan::new(), vec![ok_response("direct")]);
    let client = make_client(wire, opts);
    let resp = client
      .send_request(Request::get("http://a/direct").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.redirected_to(), None);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"direct");
  }

  // One hop.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let _srv = wire.add_script(
      "http://a",
      1201,
      Plan::new(),
      vec![
        redirect_response(302, b"/one", b""),
        ok_response("after-one"),
      ],
    );
    let client = make_client(wire, opts);
    let resp = client
      .send_request(Request::get("http://a/start").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.redirected_to(), Some("http://a/one"));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"after-one");
  }

  // Three hops across origins with query and stripped fragment.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let _srv_a = wire.add_script(
      "http://a",
      1202,
      Plan::new(),
      vec![
        redirect_response(302, b"/h2", b""),
        redirect_response(302, b"http://b:8080/h3", b""),
      ],
    );
    let _srv_b = wire.add_script(
      "http://b:8080",
      1203,
      Plan::new(),
      vec![
        redirect_response(302, b"/h4?k=v#frag", b""),
        ok_response("after-three"),
      ],
    );
    let client = make_client(wire, opts);
    let resp = client
      .send_request(Request::get("http://a/h1").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.redirected_to(), Some("http://b:8080/h4?k=v"));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"after-three");
  }

  // Decompression preserves `redirected_to` and honors the coding asked on the first hop.
  #[cfg(feature = "decompress")]
  {
    use crate::ClientOptions;

    let opts = ClientOptions::new().with_decompress(true).with_redirects(5);
    let wire = OriginWire::new(&opts);
    let gz = gzip_encode(b"decoded-after-redirect");
    let mut gz_reply = format!(
      "HTTP/1.1 200 OK\r\ncontent-encoding: gzip\r\ncontent-length: {}\r\n\r\n",
      gz.len()
    )
    .into_bytes();
    gz_reply.extend_from_slice(&gz);

    let _srv = wire.add_script(
      "http://a",
      1204,
      Plan::new(),
      vec![redirect_response(302, b"/gz", b""), gz_reply],
    );
    let client = make_client(wire, opts);
    let resp = client
      .send_request(Request::get("http://a/start").unwrap())
      .await
      .unwrap();
    assert_eq!(resp.redirected_to(), Some("http://a/gz"));
    assert_eq!(
      resp.into_body().collect(256).await.unwrap(),
      b"decoded-after-redirect"
    );
  }
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn failure_after_redirect_worsens_class_when_rewritten_to_get() {
  use http_sim::Plan;
  use sim_redirect::*;

  // POST -> 303 (NextMethod::Get) -> unreachable target must report RetryClass::Unknown, never
  // Unprocessed, because the first server may already have acted on the POST.
  {
    let opts = plain_options().with_redirects(1);
    let wire = OriginWire::new(&opts);
    let srv_a = wire.add_script(
      "http://a",
      1301,
      Plan::new(),
      vec![redirect_response(303, b"http://b/done", b"")],
    );
    let client = make_client(wire, opts);

    let send_err = client
      .send_request(Request::post("http://a/order").unwrap().with_body("buy"))
      .await
      .unwrap_err();
    let (err, returned) = send_err.into_parts();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::Unknown);
    assert!(returned.is_none());
    drop(client);
    assert_eq!(srv_a.await.unwrap().len(), 1);
  }

  // POST -> 307 (NextMethod::Same) -> unreachable target keeps RetryClass::Unprocessed because
  // the server declared it did not act on the request.
  {
    let opts = plain_options().with_redirects(1);
    let wire = OriginWire::new(&opts);
    let srv_a = wire.add_script(
      "http://a",
      1302,
      Plan::new(),
      vec![redirect_response(307, b"http://b/order", b"")],
    );
    let client = make_client(wire, opts);

    let send_err = client
      .send_request(Request::post("http://a/order").unwrap().with_body("buy"))
      .await
      .unwrap_err();
    let (err, returned) = send_err.into_parts();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::Unprocessed);
    assert!(returned.is_none());
    drop(client);
    assert_eq!(srv_a.await.unwrap().len(), 1);
  }

  // Inside `send_with_redirects`, an IdleClosed failure on attempt 0 followed by a Connect
  // (Unprocessed) failure on attempt 1 must preserve RetryClass::IdleClosed.
  {
    use http_sim::Side;

    let opts = plain_options().with_redirects(1);
    let wire = OriginWire::new(&opts);
    let warm = b"GET /warm HTTP/1.1\r\nhost: a\r\n\r\n";
    let post = b"POST /item HTTP/1.1\r\nhost: a\r\ncontent-length: 3\r\n\r\nbuy";
    let _stale = wire.add_script(
      "http://a",
      1303,
      Plan::new().with_close(Side::Left, (warm.len() + post.len()) as u64),
      vec![ok_response("w")],
    );
    let client = make_client(wire, opts);

    let r1 = client
      .send_request(Request::get("http://a/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"w");

    let send_err = client
      .send_request(
        Request::post("http://a/item")
          .unwrap()
          .with_idempotent(true)
          .with_body("buy"),
      )
      .await
      .unwrap_err();
    let (err, returned) = send_err.into_parts();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::IdleClosed);
    assert!(returned.is_some());
  }

  // Hop 0 retries after IdleClosed and receives a 307 to an unreachable origin B: the final
  // Connect error must preserve RetryClass::IdleClosed from hop 0's retried attempt.
  {
    use http_sim::Side;

    let opts = plain_options().with_redirects(2);
    let wire = OriginWire::new(&opts);
    let warm = b"GET /warm HTTP/1.1\r\nhost: a\r\n\r\n";
    let post = b"POST /item HTTP/1.1\r\nhost: a\r\ncontent-length: 3\r\n\r\nbuy";
    let _stale = wire.add_script(
      "http://a",
      1304,
      Plan::new().with_close(Side::Left, (warm.len() + post.len()) as u64),
      vec![ok_response("w")],
    );
    let srv_a2 = wire.add_script(
      "http://a",
      1305,
      Plan::new(),
      vec![redirect_response(307, b"http://b/next", b"")],
    );
    let client = make_client(wire, opts);

    let r1 = client
      .send_request(Request::get("http://a/warm").unwrap())
      .await
      .unwrap();
    assert_eq!(r1.into_body().collect(64).await.unwrap(), b"w");

    let send_err = client
      .send_request(
        Request::post("http://a/item")
          .unwrap()
          .with_idempotent(true)
          .with_body("buy"),
      )
      .await
      .unwrap_err();
    let (err, returned) = send_err.into_parts();
    assert_eq!(err.kind(), ErrorKind::Connect);
    assert_eq!(err.retry_class(), RetryClass::IdleClosed);
    assert!(returned.is_none());
    drop(client);
    assert_eq!(srv_a2.await.unwrap().len(), 1);
  }
}

#[cfg(feature = "tokio")]
#[tokio::test(start_paused = true)]
async fn cross_origin_redirect_strips_sensitive_trailers() {
  use crate::{Body, Bytes, Fields};
  use http_sim::Plan;
  use sim_redirect::*;

  // 1. 307 cross-origin POST carrying sensitive trailers (`authorization`, `cookie`,
  //    `proxy-authorization`, and a marked `x-sig`) alongside a non-sensitive trailer (`x-pub`),
  //    followed by a return to origin A: A#1 keeps all trailers, B and A#2 keep only `x-pub`.
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv_a = wire.add_script(
      "http://a:8080",
      1310,
      Plan::new(),
      vec![
        redirect_response(307, b"http://b:8080/hop2", b""),
        ok_response("back-a"),
      ],
    );
    let srv_b = wire.add_script(
      "http://b:8080",
      1311,
      Plan::new(),
      vec![redirect_response(307, b"http://a:8080/hop3", b"")],
    );

    let mut trailers = Fields::new();
    trailers
      .append("authorization", "Bearer tr-auth-111")
      .unwrap();
    trailers.append("cookie", "sid=tr-cookie-222").unwrap();
    trailers
      .append("proxy-authorization", "Basic dHItcHJveHktMzMz")
      .unwrap();
    trailers.append("x-sig", "tr-sig-444").unwrap();
    trailers.mark_sensitive("x-sig").unwrap();
    trailers.append("x-pub", "tr-pub-555").unwrap();

    let body = Body::full_with_trailers(Bytes::from(b"payload".to_vec()), trailers);
    let req = Request::post("http://a:8080/hop1").unwrap().with_body(body);

    let client = make_client(wire, opts);
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.redirected_to(), Some("http://a:8080/hop3"));
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"back-a");
    drop(client);

    let reqs_a = srv_a.await.unwrap();
    let reqs_b = srv_b.await.unwrap();
    assert_eq!(reqs_a.len(), 2);
    assert_eq!(reqs_b.len(), 1);

    let a1 = String::from_utf8_lossy(&reqs_a[0]).to_ascii_lowercase();
    for present in [
      "authorization: bearer tr-auth-111\r\n",
      "cookie: sid=tr-cookie-222\r\n",
      "proxy-authorization: basic dhitchjvehktmzmz\r\n",
      "x-sig: tr-sig-444\r\n",
      "x-pub: tr-pub-555\r\n",
    ] {
      assert!(
        a1.contains(present),
        "A#1 missing trailer `{present}`:\n{a1}"
      );
    }

    for (label, raw) in [("B", &reqs_b[0]), ("A#2", &reqs_a[1])] {
      let text = String::from_utf8_lossy(raw).to_ascii_lowercase();
      for forbidden in [
        "authorization",
        "cookie",
        "proxy-authorization",
        "x-sig",
        "tr-auth-111",
        "tr-cookie-222",
        "tr-sig-444",
      ] {
        assert!(
          !text.contains(forbidden),
          "{label} leaked sensitive trailer `{forbidden}`:\n{text}"
        );
      }
      assert!(
        text.contains("x-pub: tr-pub-555\r\n"),
        "{label} dropped non-sensitive trailer:\n{text}"
      );
      assert!(text.contains("payload"), "{label} lost body payload");
    }
  }

  // 2. When every trailer is sensitive and stripped on cross-origin 307, the next request carries
  //    no trailers (uses Content-Length instead of chunked with empty trailers).
  {
    let opts = plain_options().with_redirects(5);
    let wire = OriginWire::new(&opts);
    let srv_a = wire.add_script(
      "http://a:8080",
      1312,
      Plan::new(),
      vec![redirect_response(307, b"http://b:8080/clean", b"")],
    );
    let srv_b = wire.add_script("http://b:8080", 1313, Plan::new(), vec![ok_response("ok")]);

    let mut trailers = Fields::new();
    trailers.append("x-only-secret", "secret-only-999").unwrap();
    trailers.mark_sensitive("x-only-secret").unwrap();

    let body = Body::full_with_trailers(Bytes::from(b"data".to_vec()), trailers);
    let req = Request::post("http://a:8080/start")
      .unwrap()
      .with_body(body);

    let client = make_client(wire, opts);
    let resp = client.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(resp.into_body().collect(64).await.unwrap(), b"ok");
    drop(client);

    assert_eq!(srv_a.await.unwrap().len(), 1);
    let reqs_b = srv_b.await.unwrap();
    assert_eq!(reqs_b.len(), 1);
    let b_wire = String::from_utf8(reqs_b[0].clone()).unwrap();
    assert_eq!(
      b_wire,
      "POST /clean HTTP/1.1\r\nhost: b:8080\r\ncontent-length: 4\r\n\r\ndata"
    );
  }
}
