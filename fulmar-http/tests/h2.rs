#![cfg(feature = "h2")]

//! End-to-end HTTP/2 + HTTP/1.1 integration tests for `fulmar-http` over live sockets and TLS
//! across both `tokio` and `smol`.

#[cfg(feature = "tokio")]
#[allow(dead_code)]
#[path = "../examples/signed_api.rs"]
mod signed_api;

#[cfg(any(feature = "tokio", feature = "smol"))]
mod shared {
  use agnostic_lite::RuntimeLite as _;
  use agnostic_net::{Net, TcpListener as _, TcpStream as _};
  use fulmar_h1::{
    ClientConnection as H1ClientConnection, ClientOptions as H1ClientOptions, Switch as H1Switch,
  };
  use fulmar_h2::{
    ClientConnection as H2ClientConnection, Options as H2Options, Switch as H2Switch,
  };
  use fulmar_http::{
    AcceptorOptions, Body, BodyLength, BodySource, Bytes, ClientHandle, ClientOptions, ConnectInfo,
    Error, ErrorKind, Exchange, Fields, Limits, Method, Request, Response, RetryClass,
    ServeOptions, ServerConnection, ServerOptions, StatusCode, Timeouts, Upgraded, Version, serve,
  };
  use fulmar_net::NetStream;
  use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
  use std::{
    collections::{HashSet, VecDeque},
    future::Future,
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::{
      Arc, Mutex,
      atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll, Waker},
    time::Duration,
  };

  pub type BoxFuture = Pin<Box<dyn Future<Output = ()> + Send>>;

  #[derive(Clone)]
  pub struct StopSignal {
    inner: Arc<Mutex<(bool, Option<Waker>)>>,
  }

  impl StopSignal {
    pub fn new() -> Self {
      Self {
        inner: Arc::new(Mutex::new((false, None))),
      }
    }

    pub fn trigger(&self) {
      let waker = {
        let mut guard = self.inner.lock().unwrap();
        guard.0 = true;
        guard.1.take()
      };
      if let Some(waker) = waker {
        waker.wake();
      }
    }

    pub async fn wait(&self) {
      std::future::poll_fn(|cx| {
        let mut guard = self.inner.lock().unwrap();
        if guard.0 {
          return Poll::Ready(());
        }
        guard.1 = Some(cx.waker().clone());
        Poll::Pending
      })
      .await;
    }
  }

  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  pub fn build_tls_pair(
    server_versions: &[Version],
  ) -> (fulmar_http::TlsClient, fulmar_http::TlsServer) {
    use fulmar_http::{TlsClient, TlsServer};
    use fulmar_tls::{
      SystemClock,
      rustls::{
        ClientConfig, RootCertStore, ServerConfig,
        crypto::{CryptoProvider, Identity},
        pki_types::{CertificateDer, PrivateKeyDer},
      },
    };
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};

    #[cfg(feature = "tls-aws-lc-rs")]
    let provider: CryptoProvider = fulmar_tls::rustls_aws_lc_rs::DEFAULT_PROVIDER;
    #[cfg(all(not(feature = "tls-aws-lc-rs"), feature = "tls-ring"))]
    let provider: CryptoProvider = fulmar_tls::rustls_ring::DEFAULT_PROVIDER;

    let mut ca_params = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params
      .distinguished_name
      .push(DnType::CommonName, "fulmar-http-h2-test-ca");
    let ca_key = KeyPair::generate().unwrap();
    let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).unwrap();

    let leaf_params =
      CertificateParams::new(["localhost".to_owned(), "127.0.0.1".to_owned()]).unwrap();
    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert: CertificateDer<'static> =
      leaf_params.signed_by(&leaf_key, &issuer).unwrap().into();
    let identity = Arc::new(Identity::from_cert_chain(vec![leaf_cert]).unwrap());

    let mut roots = RootCertStore::empty();
    roots.add(issuer.der().clone()).unwrap();

    let provider = Arc::new(provider);
    let client_cfg =
      ClientConfig::builder_with_details(Arc::clone(&provider), Arc::new(SystemClock))
        .with_root_certificates(roots)
        .with_no_client_auth()
        .unwrap();
    let server_cfg = ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
      .with_no_client_auth()
      .with_single_cert(identity, PrivateKeyDer::from(leaf_key))
      .unwrap();

    (
      TlsClient::from_config(Arc::new(client_cfg)),
      TlsServer::from_config(server_cfg, server_versions).unwrap(),
    )
  }

  /// Normalized snapshot of an incoming request as observed by a server handler, factoring out
  /// only the documented HTTP/1.1 vs HTTP/2 wire differences (`host`, `content-length`,
  /// `transfer-encoding`, `connection`, and `; `-joined `cookie` values).
  #[derive(Debug, Clone, PartialEq, Eq)]
  struct NormalizedRequest {
    method: String,
    scheme: String,
    authority: String,
    path_and_query: String,
    fields: Vec<(String, Vec<u8>)>,
    cookies: Vec<u8>,
    body: Vec<u8>,
    trailers: Vec<(String, Vec<u8>)>,
  }

  fn normalize_request(
    req: &Request,
    body: Vec<u8>,
    trailers: Option<Fields>,
  ) -> NormalizedRequest {
    let head = req.head();
    let mut fields = Vec::new();
    let mut cookie_parts: Vec<&[u8]> = Vec::new();
    for f in head.fields().iter() {
      let name = f.name().to_ascii_lowercase();
      if matches!(
        name.as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "accept-encoding"
      ) {
        continue;
      }
      if name == "cookie" {
        cookie_parts.push(f.value());
        continue;
      }
      fields.push((name, f.value().to_vec()));
    }
    let mut cookies = Vec::new();
    for (i, part) in cookie_parts.into_iter().enumerate() {
      if i > 0 {
        cookies.extend_from_slice(b"; ");
      }
      cookies.extend_from_slice(part);
    }
    let mut tr = Vec::new();
    if let Some(t) = trailers {
      for f in t.iter() {
        tr.push((f.name().to_ascii_lowercase(), f.value().to_vec()));
      }
    }
    NormalizedRequest {
      method: head.method().as_str().to_owned(),
      scheme: head.scheme().as_str().to_owned(),
      authority: head.authority().to_owned(),
      path_and_query: head.path_and_query().to_owned(),
      fields,
      cookies,
      body,
      trailers: tr,
    }
  }

  /// Streaming `BodySource` that yields one chunk, waits briefly so the server flushes the
  /// response head and first chunk, and then fails with `ErrorKind::BodySource`.
  struct DelayedFailSource<N: Net> {
    first: Option<Bytes>,
    sleep: Option<BoxFuture>,
    error: Option<Error>,
    _net: std::marker::PhantomData<fn() -> N>,
  }

  impl<N: Net> BodySource for DelayedFailSource<N> {
    fn poll_data(&mut self, cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      if let Some(chunk) = self.first.take() {
        return Poll::Ready(Some(Ok(chunk)));
      }
      if self.error.is_some() {
        let sleep = self.sleep.get_or_insert_with(|| {
          Box::pin(async {
            let _ = N::Runtime::sleep(Duration::from_millis(25)).await;
          })
        });
        if sleep.as_mut().poll(cx).is_pending() {
          return Poll::Pending;
        }
        self.sleep = None;
        return Poll::Ready(self.error.take().map(Err));
      }
      Poll::Ready(None)
    }

    fn length(&self) -> BodyLength {
      BodyLength::Unknown
    }

    fn trailers(&mut self) -> Option<Fields> {
      None
    }
  }

  /// Simple streaming `BodySource` emitting chunks and optional trailers.
  struct VecSource {
    chunks: VecDeque<Bytes>,
    length: BodyLength,
    trailers: Option<Fields>,
    fail_after: Option<Error>,
  }

  impl BodySource for VecSource {
    fn poll_data(&mut self, _cx: &mut Context<'_>) -> Poll<Option<Result<Bytes, Error>>> {
      if let Some(chunk) = self.chunks.pop_front() {
        return Poll::Ready(Some(Ok(chunk)));
      }
      if let Some(err) = self.fail_after.take() {
        return Poll::Ready(Some(Err(err)));
      }
      Poll::Ready(None)
    }

    fn length(&self) -> BodyLength {
      self.length
    }

    fn trailers(&mut self) -> Option<Fields> {
      self.trailers.take()
    }
  }

  fn build_40_requests<Spawn>(base: &str, spawn_detached: &Spawn) -> Vec<(&'static str, Request)>
  where
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    let mut out: Vec<(&'static str, Request)> = Vec::with_capacity(40);

    // 1..=9: every HTTP method in use + custom PROPFIND.
    let methods: [(&'static str, Method); 9] = [
      ("get", Method::GET),
      ("head", Method::HEAD),
      ("post", Method::POST),
      ("put", Method::PUT),
      ("delete", Method::DELETE),
      ("options", Method::OPTIONS),
      ("patch", Method::PATCH),
      ("trace", Method::TRACE),
      ("propfind", Method::new("PROPFIND").unwrap()),
    ];
    for (label, method) in methods {
      let mut req = Request::new(method, &format!("{base}/m/{label}")).unwrap();
      if label == "post" || label == "put" || label == "patch" {
        req = req.with_body(format!("body-{label}"));
      }
      out.push((label, req));
    }

    // 10..=15: targets with `%2f`, `//`, `?`, query args, deep path, root.
    out.push((
      "pct-2f",
      Request::get(&format!("{base}/a%2fb%2Fc/item")).unwrap(),
    ));
    out.push((
      "double-slash",
      Request::get(&format!("{base}//double//slash")).unwrap(),
    ));
    out.push((
      "query-only",
      Request::get(&format!("{base}/search?a=1&b=two&c=%20")).unwrap(),
    ));
    out.push((
      "empty-query",
      Request::get(&format!("{base}/empty?")).unwrap(),
    ));
    out.push(("root", Request::get(&format!("{base}/")).unwrap()));
    out.push((
      "dot-seg",
      Request::get(&format!("{base}/x/y/z;p=1?k=v")).unwrap(),
    ));

    // 16..=17: caller's own `host` header (including port).
    out.push((
      "caller-host",
      Request::get(&format!("{base}/host"))
        .unwrap()
        .with_field("host", "custom.example")
        .unwrap(),
    ));
    out.push((
      "caller-host-port",
      Request::get(&format!("{base}/host-port"))
        .unwrap()
        .with_field("host", "custom.example:9443")
        .unwrap(),
    ));

    // 18..=22: repeated fields, repeated cookies, empty field value, bytes > 0x7F, sensitive field.
    out.push((
      "repeated-fields",
      Request::get(&format!("{base}/rep"))
        .unwrap()
        .with_field("x-tag", "one")
        .unwrap()
        .with_field("x-tag", "two")
        .unwrap()
        .with_field("x-tag", "three")
        .unwrap(),
    ));
    out.push((
      "cookies",
      Request::get(&format!("{base}/cookie"))
        .unwrap()
        .with_field("cookie", "a=1")
        .unwrap()
        .with_field("cookie", "b=2")
        .unwrap(),
    ));
    out.push((
      "empty-field",
      Request::get(&format!("{base}/empty-hdr"))
        .unwrap()
        .with_field("x-empty", "")
        .unwrap(),
    ));
    out.push((
      "high-bytes",
      Request::get(&format!("{base}/high"))
        .unwrap()
        .with_field("x-latin", b"caf\xe9-r\xe9sum\xe9".as_slice())
        .unwrap(),
    ));
    {
      let mut req = Request::get(&format!("{base}/sens"))
        .unwrap()
        .with_field("x-secret", "token-123")
        .unwrap();
      req
        .head_mut()
        .fields_mut()
        .mark_sensitive("x-secret")
        .unwrap();
      out.push(("sensitive", req));
    }

    // 23..=28: known bodies (empty POST, small, binary 0..255, 4 KiB, 64 KiB, known + trailers).
    out.push((
      "post-empty",
      Request::post(&format!("{base}/k/0")).unwrap().with_body(""),
    ));
    out.push((
      "post-small",
      Request::post(&format!("{base}/k/small"))
        .unwrap()
        .with_body("hello world"),
    ));
    out.push((
      "post-bin",
      Request::post(&format!("{base}/k/bin"))
        .unwrap()
        .with_body((0u8..=255).collect::<Vec<u8>>()),
    ));
    out.push((
      "post-4k",
      Request::post(&format!("{base}/k/4k"))
        .unwrap()
        .with_body(vec![0x5a; 4096]),
    ));
    out.push((
      "post-64k",
      Request::post(&format!("{base}/k/64k"))
        .unwrap()
        .with_body(vec![0xa5; 65_536]),
    ));
    {
      let mut tr = Fields::new();
      tr.append("x-checksum", "abc123").unwrap();
      out.push((
        "known-trailers",
        Request::post(&format!("{base}/k/tr"))
          .unwrap()
          .with_body(Body::full_with_trailers(b"data-tr".to_vec(), tr)),
      ));
    }

    // 29..=32: `Body::channel` (empty, multi-chunk, with trailers, larger stream).
    {
      let (tx, body) = Body::channel(1024);
      tx.finish(None);
      out.push((
        "chan-empty",
        Request::post(&format!("{base}/ch/empty"))
          .unwrap()
          .with_body(body),
      ));
    }
    {
      let (mut tx, body) = Body::channel(1024);
      spawn_detached(Box::pin(async move {
        let _ = tx.send(Bytes::from(b"part-1-".to_vec())).await;
        let _ = tx.send(Bytes::from(b"part-2".to_vec())).await;
        tx.finish(None);
      }));
      out.push((
        "chan-chunks",
        Request::post(&format!("{base}/ch/chunks"))
          .unwrap()
          .with_body(body),
      ));
    }
    {
      let (mut tx, body) = Body::channel(1024);
      spawn_detached(Box::pin(async move {
        let _ = tx.send(Bytes::from(b"ch-body".to_vec())).await;
        let mut tr = Fields::new();
        tr.append("x-end", "ch-done").unwrap();
        tx.finish(Some(tr));
      }));
      out.push((
        "chan-trailers",
        Request::post(&format!("{base}/ch/tr"))
          .unwrap()
          .with_body(body),
      ));
    }
    {
      let (mut tx, body) = Body::channel(16 * 1024);
      spawn_detached(Box::pin(async move {
        for i in 0..8u8 {
          let _ = tx.send(Bytes::from(vec![i; 2048])).await;
        }
        tx.finish(None);
      }));
      out.push((
        "chan-16k",
        Request::post(&format!("{base}/ch/16k"))
          .unwrap()
          .with_body(body),
      ));
    }

    // 33..=35: `BodySource` (exact length, unknown length, with trailers).
    {
      let src = VecSource {
        chunks: VecDeque::from([
          Bytes::from(b"src-".to_vec()),
          Bytes::from(b"exact".to_vec()),
        ]),
        length: BodyLength::Exact(9),
        trailers: None,
        fail_after: None,
      };
      out.push((
        "src-exact",
        Request::post(&format!("{base}/src/exact"))
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      ));
    }
    {
      let src = VecSource {
        chunks: VecDeque::from([
          Bytes::from(b"src-unk-1".to_vec()),
          Bytes::from(b"-2".to_vec()),
        ]),
        length: BodyLength::Unknown,
        trailers: None,
        fail_after: None,
      };
      out.push((
        "src-unknown",
        Request::post(&format!("{base}/src/unk"))
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      ));
    }
    {
      let mut tr = Fields::new();
      tr.append("x-src-tail", "ok").unwrap();
      let src = VecSource {
        chunks: VecDeque::from([Bytes::from(b"src-with-tr".to_vec())]),
        length: BodyLength::Unknown,
        trailers: Some(tr),
        fail_after: None,
      };
      out.push((
        "src-trailers",
        Request::post(&format!("{base}/src/tr"))
          .unwrap()
          .with_body(Body::from_source(Box::new(src))),
      ));
    }

    // 36..=37: `Expect: 100-continue` (known body and channel body).
    out.push((
      "expect-known",
      Request::post(&format!("{base}/exp/known"))
        .unwrap()
        .with_expect_continue(true)
        .with_body("after-100"),
    ));
    {
      let (mut tx, body) = Body::channel(1024);
      spawn_detached(Box::pin(async move {
        let _ = tx.send(Bytes::from(b"after-100-ch".to_vec())).await;
        tx.finish(None);
      }));
      out.push((
        "expect-chan",
        Request::post(&format!("{base}/exp/chan"))
          .unwrap()
          .with_expect_continue(true)
          .with_body(body),
      ));
    }

    // 38..=40: default fields override, user-agent override, and custom headers.
    out.push((
      "defaults-apply",
      Request::get(&format!("{base}/def/apply")).unwrap(),
    ));
    out.push((
      "defaults-override",
      Request::get(&format!("{base}/def/override"))
        .unwrap()
        .with_field("x-def", "mine")
        .unwrap()
        .with_field("user-agent", "caller/2")
        .unwrap(),
    ));
    out.push((
      "multi-headers",
      Request::put(&format!("{base}/put/hdrs"))
        .unwrap()
        .with_field("content-type", "application/octet-stream")
        .unwrap()
        .with_field("x-a", "1")
        .unwrap()
        .with_field("x-b", "2")
        .unwrap()
        .with_body("final-40"),
    ));

    assert_eq!(out.len(), 40);
    out
  }

  /// Runs all 40 requests over HTTP/1.1 alone and HTTP/2 alone against one `serve` and asserts
  /// the server handler observed identical normalized requests, but for what
  /// the two versions spell differently.
  pub async fn run_the_same_request_over_both<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();

    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
    let (tls_client, accept, scheme) = {
      let (tc, ts) = build_tls_pair(&[Version::H2, Version::Http11]);
      (Some(tc), AcceptorOptions::new().with_tls(ts), "https")
    };
    #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
    let (accept, scheme) = (AcceptorOptions::new(), "http");

    let recorded_h1 = Arc::new(Mutex::new(Vec::<NormalizedRequest>::new()));
    let recorded_h2 = Arc::new(Mutex::new(Vec::<NormalizedRequest>::new()));
    let rec1 = Arc::clone(&recorded_h1);
    let rec2 = Arc::clone(&recorded_h2);

    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let serve_done = StopSignal::new();
    let serve_done_task = serve_done.clone();

    let server_opts = ServerOptions::<N>::new(accept).unwrap();
    let handler = move |exchange: Exchange<N>| {
      let rec1 = Arc::clone(&rec1);
      let rec2 = Arc::clone(&rec2);
      async move {
        let ver = exchange.info().version();
        let (req, resp) = exchange.into_parts();
        let head_clone = Request::from_parts(
          req.head().clone(),
          Body::empty(),
          fulmar_http::RequestOptions::default(),
        );
        let mut body = req.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
          data.extend_from_slice(&chunk.unwrap());
        }
        let trailers = body.trailers();
        let snap = normalize_request(&head_clone, data, trailers);
        if ver == Some(Version::H2) {
          rec2.lock().unwrap().push(snap);
        } else {
          rec1.lock().unwrap().push(snap);
        }
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await;
      }
    };

    spawn_detached(Box::pin(async move {
      let open = serve::<N, _, _, _>(
        listener,
        ServeOptions::new(server_opts),
        handler,
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      serve_done_task.trigger();
    }));

    let mut default_fields = Fields::new();
    default_fields.append("x-def", "from-client").unwrap();
    let make_client_opts = |ver: Version| {
      let opts = ClientOptions::new()
        .with_versions(&[ver])
        .with_h2_prior_knowledge(ver == Version::H2 && scheme == "http")
        .with_default_fields(default_fields.clone())
        .with_user_agent("fulmar-test/1.0")
        .unwrap();
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      let opts = match &tls_client {
        Some(tc) => opts.with_dial(fulmar_http::DialOptions::new().with_tls(tc.clone())),
        None => opts,
      };
      opts
    };

    let c_h1 = ClientHandle::<N>::new(make_client_opts(Version::Http11)).unwrap();
    let c_h2 = ClientHandle::<N>::new(make_client_opts(Version::H2)).unwrap();
    let base = format!("{scheme}://127.0.0.1:{}", addr.port());

    let reqs_h1 = build_40_requests(&base, &spawn_detached);
    let reqs_h2 = build_40_requests(&base, &spawn_detached);

    let mut labels = Vec::with_capacity(40);
    for (label, req) in reqs_h1 {
      labels.push(label);
      let resp = c_h1.send_request(req).await.unwrap();
      assert_eq!(resp.status(), StatusCode::OK, "H1 failed on `{label}`");
      let _ = resp.into_body().collect(64).await.unwrap();
    }
    for (label, req) in reqs_h2 {
      let resp = c_h2.send_request(req).await.unwrap();
      assert_eq!(resp.status(), StatusCode::OK, "H2 failed on `{label}`");
      let _ = resp.into_body().collect(64).await.unwrap();
    }

    drop(c_h1);
    drop(c_h2);
    stop.trigger();
    serve_done.wait().await;

    let h1 = recorded_h1.lock().unwrap();
    let h2 = recorded_h2.lock().unwrap();
    assert_eq!(h1.len(), 40);
    assert_eq!(h2.len(), 40);
    for (idx, label) in labels.iter().enumerate() {
      assert_eq!(
        h1[idx], h2[idx],
        "request #{idx} (`{label}`) differed between HTTP/1.1 and HTTP/2"
      );
    }
  }

  #[cfg(feature = "decompress")]
  fn gzip_encode(data: &[u8]) -> Vec<u8> {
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

  /// Compares responses over HTTP/1.1 vs HTTP/2 for known bodies, streamed bodies, trailers,
  /// HEAD, 204, 304, gzip, 1 MB, early answer before upload ends, and failing sources.
  pub async fn run_the_same_answer_over_both<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();

    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
    let (tls_client, accept, scheme) = {
      let (tc, ts) = build_tls_pair(&[Version::H2, Version::Http11]);
      (Some(tc), AcceptorOptions::new().with_tls(ts), "https")
    };
    #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
    let (accept, scheme) = (AcceptorOptions::new(), "http");

    let one_mb: Vec<u8> = (0..1_048_576usize)
      .map(|i| ((i.wrapping_mul(37)) & 0xff) as u8)
      .collect();
    let one_mb_srv = Arc::new(one_mb.clone());

    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let serve_done = StopSignal::new();
    let serve_done_task = serve_done.clone();

    let server_opts = ServerOptions::<N>::new(accept)
      .unwrap()
      .with_limits(Limits::server().with_max_body_bytes(Some(2 * 1024 * 1024)));
    let handler = move |exchange: Exchange<N>| {
      let one_mb_srv = Arc::clone(&one_mb_srv);
      async move {
        let (req, resp) = exchange.into_parts();
        let path = req.head().path().to_owned();
        match path.as_str() {
          "/known" => {
            let _ = resp
              .respond(
                Response::new(StatusCode::OK)
                  .with_field("x-kind", "known")
                  .unwrap()
                  .with_body("hello-known"),
              )
              .await;
          }
          "/stream" => {
            let head = Response::new(StatusCode::OK)
              .with_field("x-kind", "stream")
              .unwrap()
              .map_body(|_| ());
            let mut w = resp.start(head, BodyLength::Unknown).await.unwrap();
            w.send(Bytes::from(b"chunk-a-".to_vec())).await.unwrap();
            w.send(Bytes::from(b"chunk-b".to_vec())).await.unwrap();
            let mut tr = Fields::new();
            tr.append("x-tail", "stream-end").unwrap();
            w.finish(Some(&tr)).await.unwrap();
          }
          "/head" => {
            let _ = resp
              .respond(
                Response::new(StatusCode::OK)
                  .with_field("x-head", "yes")
                  .unwrap()
                  .with_body("discarded-on-head"),
              )
              .await;
          }
          "/204" => {
            let _ = resp
              .respond(
                Response::new(StatusCode::NO_CONTENT)
                  .with_field("x-empty", "204")
                  .unwrap(),
              )
              .await;
          }
          "/304" => {
            let _ = resp
              .respond(
                Response::new(StatusCode::NOT_MODIFIED)
                  .with_field("etag", "\"v1\"")
                  .unwrap(),
              )
              .await;
          }
          #[cfg(feature = "decompress")]
          "/gzip" => {
            let gz = gzip_encode(b"compressed-payload-for-both-versions");
            let _ = resp
              .respond(
                Response::new(StatusCode::OK)
                  .with_field("content-encoding", "gzip")
                  .unwrap()
                  .with_body(gz),
              )
              .await;
          }
          "/1mb" => {
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body((*one_mb_srv).clone()))
              .await;
          }
          "/early" => {
            // Answer immediately WITHOUT reading the client's in-flight upload.
            let _ = resp
              .respond(Response::new(StatusCode::UNAUTHORIZED).with_body("early-reject"))
              .await;
          }
          "/read-body" => {
            // Consume the request body before answering so a failing client `BodySource` cannot
            // race against an early `200 OK` response.
            if req.into_body().collect(1024).await.is_ok() {
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("body-read"))
                .await;
            }
          }
          "/fail-resp-source" => {
            let src = DelayedFailSource::<N> {
              first: Some(Bytes::from(b"before-fail".to_vec())),
              sleep: None,
              error: Some(Error::new(ErrorKind::BodySource, RetryClass::Unknown)),
              _net: std::marker::PhantomData,
            };
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body(Body::from_source(Box::new(src))))
              .await;
          }
          _ => {
            let _ = resp.respond(Response::new(StatusCode::NOT_FOUND)).await;
          }
        }
      }
    };

    spawn_detached(Box::pin(async move {
      let open = serve::<N, _, _, _>(
        listener,
        ServeOptions::new(server_opts),
        handler,
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      serve_done_task.trigger();
    }));

    let make_client = |ver: Version| {
      let opts = ClientOptions::new()
        .with_versions(&[ver])
        .with_h2_prior_knowledge(ver == Version::H2 && scheme == "http")
        .with_limits(Limits::client().with_max_body_bytes(Some(2 * 1024 * 1024)));
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      let opts = match &tls_client {
        Some(tc) => opts.with_dial(fulmar_http::DialOptions::new().with_tls(tc.clone())),
        None => opts,
      };
      ClientHandle::<N>::new(opts).unwrap()
    };

    let c1 = make_client(Version::Http11);
    let c2 = make_client(Version::H2);
    let base = format!("{scheme}://127.0.0.1:{}", addr.port());

    #[derive(Debug, PartialEq, Eq)]
    struct Ans {
      status: StatusCode,
      fields: Vec<(String, Vec<u8>)>,
      body: Vec<u8>,
      trailers: Vec<(String, Vec<u8>)>,
    }

    async fn fetch<N: Net>(client: &ClientHandle<N>, req: Request) -> Ans {
      let resp = client.send_request(req).await.unwrap();
      let status = resp.status();
      let mut fields: Vec<(String, Vec<u8>)> = resp
        .fields()
        .iter()
        .filter(|f| {
          !matches!(
            f.name().to_ascii_lowercase().as_str(),
            "date" | "content-length" | "transfer-encoding" | "connection"
          )
        })
        .map(|f| (f.name().to_ascii_lowercase(), f.value().to_vec()))
        .collect();
      fields.sort();
      let mut body = resp.into_body();
      let mut data = Vec::new();
      while let Some(chunk) = body.data().await {
        data.extend_from_slice(&chunk.unwrap());
      }
      let mut trailers: Vec<(String, Vec<u8>)> = body
        .trailers()
        .map(|t| {
          t.iter()
            .map(|f| (f.name().to_ascii_lowercase(), f.value().to_vec()))
            .collect()
        })
        .unwrap_or_default();
      trailers.sort();
      Ans {
        status,
        fields,
        body: data,
        trailers,
      }
    }

    // 1. Known, streamed+trailers, HEAD, 204, 304, 1 MB.
    let cases = [
      (Method::GET, "/known"),
      (Method::GET, "/stream"),
      (Method::HEAD, "/head"),
      (Method::GET, "/204"),
      (Method::GET, "/304"),
      #[cfg(feature = "decompress")]
      (Method::GET, "/gzip"),
      (Method::GET, "/1mb"),
    ];
    for (method, path) in cases {
      let a1 = fetch(
        &c1,
        Request::new(method.clone(), &format!("{base}{path}")).unwrap(),
      )
      .await;
      let a2 = fetch(&c2, Request::new(method, &format!("{base}{path}")).unwrap()).await;
      assert_eq!(a1, a2, "answer differed on `{path}`");
      if path == "/1mb" {
        assert_eq!(a1.body, one_mb);
      }
      #[cfg(feature = "decompress")]
      if path == "/gzip" {
        assert_eq!(a1.body, b"compressed-payload-for-both-versions");
      }
    }

    // 2. Early answer before upload ends.
    for (label, client) in [("h1", &c1), ("h2", &c2)] {
      let (mut tx, body) = Body::channel(16 * 1024);
      let _ = tx.send(Bytes::from(b"first-piece".to_vec())).await;
      let resp = client
        .send_request(
          Request::post(&format!("{base}/early"))
            .unwrap()
            .with_body(body),
        )
        .await
        .unwrap();
      assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "{label}");
      assert_eq!(
        resp.into_body().collect(64).await.unwrap(),
        b"early-reject",
        "{label}"
      );
      drop(tx);
    }

    // 3. Failing request `BodySource` -> `ErrorKind::BodySource` on both.
    for (label, client) in [("h1", &c1), ("h2", &c2)] {
      let src = VecSource {
        chunks: VecDeque::from([Bytes::from(b"part".to_vec())]),
        length: BodyLength::Unknown,
        trailers: None,
        fail_after: Some(Error::new(ErrorKind::BodySource, RetryClass::Unknown)),
      };
      let err = client
        .send_request(
          Request::post(&format!("{base}/read-body"))
            .unwrap()
            .with_body(Body::from_source(Box::new(src))),
        )
        .await
        .unwrap_err();
      assert_eq!(err.error().kind(), ErrorKind::BodySource, "{label}");
    }

    // 4. Failing server response `BodySource` -> both clients observe a stream/transport error
    //    (never silently returning a truncated body as `Ok`).
    for (label, client) in [("h1", &c1), ("h2", &c2)] {
      let resp = client
        .send_request(Request::get(&format!("{base}/fail-resp-source")).unwrap())
        .await
        .unwrap();
      let err = resp.into_body().collect(1024).await.unwrap_err();
      assert!(
        matches!(
          err.kind(),
          ErrorKind::Closed | ErrorKind::Reset | ErrorKind::Io | ErrorKind::Protocol
        ),
        "{label}: unexpected failing-source error {err:?}"
      );
    }

    drop(c1);
    drop(c2);
    stop.trigger();
    serve_done.wait().await;
  }

  /// Runs ONE echo handler under 3 server loops (spawned, `drive_with`, `serve`) across 4 doors
  /// (HTTP/1.1 & HTTP/2, plain & TLS).
  pub async fn run_one_program_for_both<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    async fn echo_handler<N: Net>(exchange: Exchange<N>) {
      let (req, resp) = exchange.into_parts();
      let body = req.into_body().collect(64 * 1024).await.unwrap();
      let _ = resp
        .respond(Response::new(StatusCode::OK).with_body(body))
        .await;
    }

    #[derive(Clone, Copy, Debug)]
    enum LoopKind {
      Spawned,
      DriveWith,
      Serve,
    }

    #[derive(Clone, Copy, Debug)]
    struct Door {
      version: Version,
      tls: bool,
    }

    let doors: &[Door] = &[
      Door {
        version: Version::Http11,
        tls: false,
      },
      Door {
        version: Version::H2,
        tls: false,
      },
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      Door {
        version: Version::Http11,
        tls: true,
      },
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      Door {
        version: Version::H2,
        tls: true,
      },
    ];

    for loop_kind in [LoopKind::Spawned, LoopKind::DriveWith, LoopKind::Serve] {
      for door in doors {
        let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
          .await
          .unwrap();
        let addr = listener.local_addr().unwrap();

        #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
        let (tls_client, accept) = if door.tls {
          let (tc, ts) = build_tls_pair(&[Version::H2, Version::Http11]);
          (Some(tc), AcceptorOptions::new().with_tls(ts))
        } else {
          (None, AcceptorOptions::new())
        };
        #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
        let accept = AcceptorOptions::new();

        let server_opts = ServerOptions::<N>::new(accept).unwrap();
        let stop = StopSignal::new();
        let stop_srv = stop.clone();
        let done = StopSignal::new();
        let done_task = done.clone();
        let spawn_inner = spawn_detached.clone();

        match loop_kind {
          LoopKind::Serve => {
            spawn_detached(Box::pin(async move {
              let open = serve::<N, _, _, _>(
                listener,
                ServeOptions::new(server_opts),
                echo_handler::<N>,
                stop_srv.wait(),
              )
              .await;
              assert_eq!(open, 0);
              done_task.trigger();
            }));
          }
          LoopKind::Spawned | LoopKind::DriveWith => {
            spawn_detached(Box::pin(async move {
              let (tcp, _) = listener.accept().await.unwrap();
              let mut conn = ServerConnection::<N>::accept(tcp, &server_opts)
                .await
                .unwrap();
              assert_eq!(conn.version(), door.version);
              while let Ok(Some(ex)) = conn.next_request().await {
                match loop_kind {
                  LoopKind::Spawned => spawn_inner(Box::pin(echo_handler::<N>(ex))),
                  LoopKind::DriveWith => conn.drive_with(echo_handler::<N>(ex)).await,
                  LoopKind::Serve => unreachable!(),
                }
              }
              done_task.trigger();
            }));
          }
        }

        let client_opts = ClientOptions::new()
          .with_versions(&[door.version])
          .with_h2_prior_knowledge(door.version == Version::H2 && !door.tls);
        #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
        let client_opts = match tls_client {
          Some(tc) => client_opts.with_dial(fulmar_http::DialOptions::new().with_tls(tc)),
          None => client_opts,
        };
        let client = ClientHandle::<N>::new(client_opts).unwrap();
        let scheme = if door.tls { "https" } else { "http" };
        let url = format!("{scheme}://127.0.0.1:{}/echo", addr.port());

        for i in 0..5usize {
          let msg = format!("{loop_kind:?}-{door:?}-{i}");
          let resp = client
            .send_request(Request::post(&url).unwrap().with_body(msg.clone()))
            .await
            .unwrap();
          assert_eq!(resp.status(), StatusCode::OK);
          assert_eq!(
            resp.into_body().collect(1024).await.unwrap(),
            msg.as_bytes()
          );
        }

        drop(client);
        stop.trigger();
        done.wait().await;
      }
    }
  }

  /// Verifies ALPN negotiation for both preference orders, server capabilities (H1-only, H2-only,
  /// both, no ALPN), 1-version client lists, `OtherVersion` mismatch, and exact socket counts.
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  pub async fn run_alpn_decides<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    use fulmar_http::DialOptions;

    async fn run_case<N, Spawn>(
      server_alpn: Option<&[Version]>,
      client_versions: &[Version],
      spawn_detached: Spawn,
    ) -> (Result<Option<Version>, ErrorKind>, usize)
    where
      N: Net,
      Spawn: Fn(BoxFuture) + Clone + Send + 'static,
    {
      let (tls_client, tls_server) = build_tls_pair(server_alpn.unwrap_or(&[]));
      let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let addr = listener.local_addr().unwrap();
      let accepts = Arc::new(AtomicUsize::new(0));
      let accepts_srv = Arc::clone(&accepts);
      let server_opts =
        ServerOptions::<N>::new(AcceptorOptions::new().with_tls(tls_server)).unwrap();
      let done = Arc::new(AtomicBool::new(false));
      let done_srv = Arc::clone(&done);
      let spawn_c = spawn_detached.clone();

      spawn_detached(Box::pin(async move {
        while !done_srv.load(Ordering::SeqCst) {
          let Ok((tcp, _)) = listener.accept().await else {
            break;
          };
          if done_srv.load(Ordering::SeqCst) {
            break;
          }
          accepts_srv.fetch_add(1, Ordering::SeqCst);
          let opts = server_opts.clone();
          spawn_c(Box::pin(async move {
            let Ok(mut conn) = ServerConnection::<N>::accept(tcp, &opts).await else {
              return;
            };
            while let Ok(Some(ex)) = conn.next_request().await {
              let (_req, resp) = ex.into_parts();
              let _ = resp
                .respond(Response::new(StatusCode::OK).with_body("ok"))
                .await;
            }
          }));
        }
      }));

      let client = ClientHandle::<N>::new(
        ClientOptions::new()
          .with_versions(client_versions)
          .with_dial(DialOptions::new().with_tls(tls_client)),
      )
      .unwrap();
      let url = format!("https://127.0.0.1:{}/alpn", addr.port());
      let outcome = match client.send_request(Request::get(&url).unwrap()).await {
        Ok(resp) => {
          let ver = resp.info().and_then(|i| i.version());
          let _ = resp.into_body().collect(64).await.unwrap();
          Ok(ver)
        }
        Err(err) => Err(err.error().kind()),
      };
      drop(client);
      done.store(true, Ordering::SeqCst);
      let _ = N::TcpStream::connect(addr).await;
      (outcome, accepts.load(Ordering::SeqCst))
    }

    // 1. Client `[H2, Http11]` vs server `[H2, Http11]` -> H2, 1 socket.
    let (res, socks) = run_case::<N, _>(
      Some(&[Version::H2, Version::Http11]),
      &[Version::H2, Version::Http11],
      spawn_detached.clone(),
    )
    .await;
    assert_eq!(res, Ok(Some(Version::H2)));
    assert_eq!(socks, 1);

    // 2. Client `[Http11, H2]` vs server `[H2, Http11]` and vs server `[Http11, H2]`, 1 socket each.
    let (res, socks) = run_case::<N, _>(
      Some(&[Version::H2, Version::Http11]),
      &[Version::Http11, Version::H2],
      spawn_detached.clone(),
    )
    .await;
    assert_eq!(res, Ok(Some(Version::H2)));
    assert_eq!(socks, 1);

    let (res, socks) = run_case::<N, _>(
      Some(&[Version::Http11, Version::H2]),
      &[Version::Http11, Version::H2],
      spawn_detached.clone(),
    )
    .await;
    assert_eq!(res, Ok(Some(Version::Http11)));
    assert_eq!(socks, 1);

    // 3. Server H1-only + client `[H2, Http11]` -> Http11, 1 socket.
    let (res, socks) = run_case::<N, _>(
      Some(&[Version::Http11]),
      &[Version::H2, Version::Http11],
      spawn_detached.clone(),
    )
    .await;
    assert_eq!(res, Ok(Some(Version::Http11)));
    assert_eq!(socks, 1);

    // 4. Server H2-only + client `[H2, Http11]` -> H2, 1 socket.
    let (res, socks) = run_case::<N, _>(
      Some(&[Version::H2]),
      &[Version::H2, Version::Http11],
      spawn_detached.clone(),
    )
    .await;
    assert_eq!(res, Ok(Some(Version::H2)));
    assert_eq!(socks, 1);

    // 5. Server no ALPN + client `[H2, Http11]` -> falls back to Http11 (`info.version() == Some(Http11)`), 1 socket.
    let (res, socks) = run_case::<N, _>(
      None,
      &[Version::H2, Version::Http11],
      spawn_detached.clone(),
    )
    .await;
    assert_eq!(res, Ok(Some(Version::Http11)));
    assert_eq!(socks, 1);

    // 6. Server no ALPN + client `[H2]` alone -> closes and reports `OtherVersion`, 1 socket!
    let (res, socks) = run_case::<N, _>(None, &[Version::H2], spawn_detached.clone()).await;
    assert_eq!(res, Err(ErrorKind::OtherVersion));
    assert_eq!(socks, 1);

    // 7. Client `[Http11]` alone vs server `[H2, Http11]` -> Http11, 1 socket.
    let (res, socks) = run_case::<N, _>(
      Some(&[Version::H2, Version::Http11]),
      &[Version::Http11],
      spawn_detached.clone(),
    )
    .await;
    assert_eq!(res, Ok(Some(Version::Http11)));
    assert_eq!(socks, 1);

    // 8. Plain `http://` origin with `[H2]` alone and `h2_prior_knowledge = false` ->
    //    `OtherVersion`, 0 sockets!
    let client = ClientHandle::<N>::new(
      ClientOptions::new()
        .with_versions(&[Version::H2])
        .with_h2_prior_knowledge(false),
    )
    .unwrap();
    let err = client
      .send_request(Request::get("http://127.0.0.1:9/plain").unwrap())
      .await
      .unwrap_err();
    assert_eq!(err.error().kind(), ErrorKind::OtherVersion);
    assert_eq!(err.error().retry_class(), RetryClass::Unprocessed);
  }

  /// Exercises prior-knowledge HTTP/2 on `http://` origins and against an HTTP/1.1-only server.
  pub async fn run_prior_knowledge<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    // 1. Plain `http://` origin with prior knowledge against default `serve` -> H2 on 1 socket.
    {
      let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let addr = listener.local_addr().unwrap();
      let stop = StopSignal::new();
      let stop_srv = stop.clone();
      let done = StopSignal::new();
      let done_task = done.clone();

      let server_opts = ServerOptions::<N>::new(AcceptorOptions::new()).unwrap();
      spawn_detached(Box::pin(async move {
        let open = serve::<N, _, _, _>(
          listener,
          ServeOptions::new(server_opts),
          |ex: Exchange<N>| async move {
            let (_req, resp) = ex.into_parts();
            let _ = resp
              .respond(Response::new(StatusCode::OK).with_body("h2c"))
              .await;
          },
          stop_srv.wait(),
        )
        .await;
        assert_eq!(open, 0);
        done_task.trigger();
      }));

      let client =
        ClientHandle::<N>::new(ClientOptions::new().with_h2_prior_knowledge(true)).unwrap();
      let url = format!("http://127.0.0.1:{}/pk", addr.port());
      for _ in 0..5 {
        let resp = client
          .send_request(Request::get(&url).unwrap())
          .await
          .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert_eq!(resp.info().and_then(|i| i.version()), Some(Version::H2));
        assert_eq!(resp.into_body().collect(64).await.unwrap(), b"h2c");
      }
      assert_eq!(client.stats().shared(), 1);
      drop(client);
      stop.trigger();
      done.wait().await;
    }

    // 2. Plain `http://` origin with prior knowledge against a server that speaks HTTP/1.1 alone:
    //    returns an error and makes NO second try (exactly 1 accepted socket).
    {
      let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
        .await
        .unwrap();
      let addr = listener.local_addr().unwrap();
      let accepts = Arc::new(AtomicUsize::new(0));
      let accepts_srv = Arc::clone(&accepts);
      let done = Arc::new(AtomicBool::new(false));
      let done_srv = Arc::clone(&done);
      let server_opts = ServerOptions::<N>::new(AcceptorOptions::new())
        .unwrap()
        .with_h2_prior_knowledge(false);

      spawn_detached(Box::pin(async move {
        while !done_srv.load(Ordering::SeqCst) {
          let Ok((tcp, _)) = listener.accept().await else {
            break;
          };
          if done_srv.load(Ordering::SeqCst) {
            break;
          }
          accepts_srv.fetch_add(1, Ordering::SeqCst);
          let Ok(mut conn) = ServerConnection::<N>::accept(tcp, &server_opts).await else {
            continue;
          };
          while conn.next_request().await.is_ok_and(|x| x.is_some()) {}
        }
      }));

      let client =
        ClientHandle::<N>::new(ClientOptions::new().with_h2_prior_knowledge(true)).unwrap();
      let url = format!("http://127.0.0.1:{}/fail", addr.port());
      let err = client
        .send_request(Request::get(&url).unwrap())
        .await
        .unwrap_err();
      assert!(
        matches!(
          err.error().kind(),
          ErrorKind::Protocol | ErrorKind::Closed | ErrorKind::Io
        ),
        "unexpected error talking h2c to H1-only server: {:?}",
        err.error()
      );
      drop(client);
      done.store(true, Ordering::SeqCst);
      let _ = N::TcpStream::connect(addr).await;
      assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "must not retry prior-knowledge failure against H1-only server"
      );
    }
  }

  /// Exercises `stopping_loses_no_answer` with concurrent clients of BOTH HTTP/1.1 and HTTP/2,
  /// PLUS a client stopped mid-preface (closed at once when `stop` arrives).
  pub async fn run_stopping_loses_no_answer<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();

    let started = Arc::new(Mutex::new(HashSet::<u64>::new()));
    let answered = Arc::new(Mutex::new(HashSet::<u64>::new()));
    let started_count = Arc::new(AtomicUsize::new(0));
    let stop = StopSignal::new();
    let trigger = StopSignal::new();

    let started_h = Arc::clone(&started);
    let count_h = Arc::clone(&started_count);
    let trigger_h = trigger.clone();

    let server_opts = ServerOptions::<N>::new(AcceptorOptions::new()).unwrap();
    let serve_done = StopSignal::new();
    let serve_done_task = serve_done.clone();
    let stop_srv = stop.clone();

    let handler = move |exchange: Exchange<N>| {
      let started = Arc::clone(&started_h);
      let count = Arc::clone(&count_h);
      let trigger = trigger_h.clone();
      async move {
        let (req, resp) = exchange.into_parts();
        let id: u64 = req
          .head()
          .fields()
          .get("x-id")
          .and_then(|v| std::str::from_utf8(v).ok())
          .and_then(|s| s.parse().ok())
          .unwrap();
        started.lock().unwrap().insert(id);
        if count.fetch_add(1, Ordering::SeqCst) + 1 == 24 {
          trigger.trigger();
        }
        let _ = N::Runtime::sleep(Duration::from_millis(5)).await;
        let body = req.into_body().collect(64 * 1024).await.unwrap();
        let _ = resp
          .respond(
            Response::new(StatusCode::OK)
              .with_field("x-id", id.to_string())
              .unwrap()
              .with_body(body),
          )
          .await;
      }
    };

    let open_result = Arc::new(Mutex::new(None::<usize>));
    let open_out = Arc::clone(&open_result);
    spawn_detached(Box::pin(async move {
      let open = serve::<N, _, _, _>(
        listener,
        ServeOptions::new(server_opts),
        handler,
        stop_srv.wait(),
      )
      .await;
      *open_out.lock().unwrap() = Some(open);
      serve_done_task.trigger();
    }));

    // Open one client that sends only half a preface (`PRI * `) and stalls: `stop` must close it
    // immediately without waiting for `request_head` or `drain`.
    let mut half_preface = N::TcpStream::connect(addr).await.unwrap();
    half_preface.write_all(b"PRI * ").await.unwrap();
    half_preface.flush().await.unwrap();

    let stop_trigger = stop.clone();
    spawn_detached(Box::pin(async move {
      trigger.wait().await;
      let _ = N::Runtime::sleep(Duration::from_millis(10)).await;
      stop_trigger.trigger();
    }));

    let c_h1 = ClientHandle::<N>::new(
      ClientOptions::new()
        .with_versions(&[Version::Http11])
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
    )
    .unwrap();
    let c_h2 = ClientHandle::<N>::new(
      ClientOptions::new()
        .with_versions(&[Version::H2])
        .with_h2_prior_knowledge(true)
        .with_timeouts(Timeouts::client().with_connect(Some(Duration::from_secs(2)))),
    )
    .unwrap();

    let workers_done = Arc::new(AtomicUsize::new(0));
    let all_workers = StopSignal::new();
    let url = format!("http://127.0.0.1:{}/item", addr.port());

    // 16 HTTP/1.1 workers + 16 HTTP/2 workers concurrently.
    for w in 0..32u64 {
      let client = if w.is_multiple_of(2) {
        c_h1.clone()
      } else {
        c_h2.clone()
      };
      let url = url.clone();
      let answered = Arc::clone(&answered);
      let workers_done = Arc::clone(&workers_done);
      let all_workers = all_workers.clone();
      spawn_detached(Box::pin(async move {
        for r in 0..16u64 {
          let id = w * 100 + r;
          let payload = format!("msg-{id}");
          let req = Request::post(&url)
            .unwrap()
            .with_field("x-id", id.to_string())
            .unwrap()
            .with_retry(false)
            .with_body(payload.clone());
          match client.send_request(req).await {
            Ok(resp) => {
              assert_eq!(resp.status(), StatusCode::OK);
              let got = resp.into_body().collect(1024).await.unwrap();
              assert_eq!(got, payload.as_bytes());
              answered.lock().unwrap().insert(id);
            }
            Err(_) => break,
          }
        }
        if workers_done.fetch_add(1, Ordering::SeqCst) + 1 == 32 {
          all_workers.trigger();
        }
      }));
    }

    all_workers.wait().await;
    drop(c_h1);
    drop(c_h2);
    serve_done.wait().await;

    // Half-preface client must have been closed immediately by `stop`, and `serve` returned 0.
    let mut eof_buf = [0u8; 32];
    assert!(matches!(
      half_preface.read(&mut eof_buf).await,
      Ok(0) | Err(_)
    ));
    assert_eq!(*open_result.lock().unwrap(), Some(0));

    let started = started.lock().unwrap();
    let answered = answered.lock().unwrap();
    assert!(!started.is_empty());
    for id in started.iter() {
      assert!(
        answered.contains(id),
        "request {id} entered handler before stop but lost its answer"
      );
    }
  }

  /// Exercises `Responder::upgrade` (through `fulmar_http::Upgraded` with `info().version()`) and
  /// `Responder::into_websocket` (behind `websocket`) over BOTH HTTP/1.1 and HTTP/2.
  pub async fn run_an_upgrade_in_either_version<N, Spawn>(spawn_detached: Spawn)
  where
    N: Net,
    Spawn: Fn(BoxFuture) + Clone + Send + 'static,
  {
    let listener = N::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
    let addr = listener.local_addr().unwrap();

    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
    let (tls_client, accept, use_tls) = {
      let (tc, ts) = build_tls_pair(&[Version::H2, Version::Http11]);
      (Some(tc), AcceptorOptions::new().with_tls(ts), true)
    };
    #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
    let (accept, use_tls) = (AcceptorOptions::new(), false);

    let server_opts = ServerOptions::<N>::new(accept)
      .unwrap()
      .with_h2(H2Options::server().with_extended_connect(true))
      .unwrap();
    let stop = StopSignal::new();
    let stop_srv = stop.clone();
    let done = StopSignal::new();
    let done_task = done.clone();

    let seen_versions = Arc::new(Mutex::new(Vec::<Option<Version>>::new()));
    let seen_h = Arc::clone(&seen_versions);

    let handler = move |exchange: Exchange<N>| {
      let seen_h = Arc::clone(&seen_h);
      async move {
        let (req, resp) = exchange.into_parts();
        match req.head().protocol() {
          Some("echo") => {
            let mut upgraded: Upgraded<N> = resp
              .upgrade(
                Response::new(StatusCode::OK)
                  .with_field("x-proto", "echo")
                  .unwrap()
                  .map_body(|_| ()),
              )
              .await
              .unwrap();
            seen_h.lock().unwrap().push(upgraded.info().version());
            let mut buf = [0u8; 256];
            loop {
              let n = upgraded.read(&mut buf).await.unwrap();
              if n == 0 {
                break;
              }
              upgraded.write_all(&buf[..n]).await.unwrap();
              upgraded.flush().await.unwrap();
            }
            let _ = upgraded.close().await;
          }
          #[cfg(feature = "websocket")]
          Some("websocket") => {
            use fulmar_reactor::{CloseCode, Message};
            let mut ws = resp
              .into_websocket(fulmar_http::AcceptOptions::new())
              .await
              .unwrap();
            while let Some(Ok(msg)) = ws.next().await {
              if let Message::Text(text) = msg {
                ws.send_text(&format!("ws:{text}")).await.unwrap();
              }
            }
            let _ = ws.close(CloseCode::Normal, "bye").await;
          }
          _ => {
            let _ = resp.respond(Response::new(StatusCode::BAD_REQUEST)).await;
          }
        }
      }
    };

    spawn_detached(Box::pin(async move {
      let open = serve::<N, _, _, _>(
        listener,
        ServeOptions::new(server_opts),
        handler,
        stop_srv.wait(),
      )
      .await;
      assert_eq!(open, 0);
      done_task.trigger();
    }));

    // Helper to connect a `NetStream` with the chosen version (via ALPN when TLS is on).
    let connect_stream = |version: Version| {
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      let tc = tls_client.clone();
      async move {
        let tcp = N::TcpStream::connect(addr).await.unwrap();
        let stream = NetStream::<N::TcpStream>::plain(tcp, ConnectInfo::new(Some(addr)));
        #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
        if let Some(tc) = tc {
          return tc.connect(stream, "localhost", &[version]).await.unwrap();
        }
        let _ = version;
        stream
      }
    };

    // 1. Custom `echo` upgrade over HTTP/1.1.
    {
      let stream = connect_stream(Version::Http11).await;
      let conn = H1ClientConnection::<N>::new(stream, &H1ClientOptions::new());
      let scheme = if use_tls { "https" } else { "http" };
      let req = Request::get(&format!("{scheme}://localhost/echo"))
        .unwrap()
        .with_upgrade("echo")
        .unwrap();
      let H1Switch::Switched(head, mut up) = conn.upgrade(req).await.unwrap() else {
        panic!("expected H1 101 switch");
      };
      assert_eq!(head.status(), StatusCode::SWITCHING_PROTOCOLS);
      assert_eq!(head.fields().get("upgrade"), Some(b"echo".as_slice()));
      assert_eq!(head.fields().get("x-proto"), Some(b"echo".as_slice()));

      up.write_all(b"ping-h1").await.unwrap();
      up.flush().await.unwrap();
      let mut reply = [0u8; 7];
      up.read_exact(&mut reply).await.unwrap();
      assert_eq!(&reply, b"ping-h1");
      up.close().await.unwrap();
    }

    // 2. Custom `echo` upgrade over HTTP/2 (Extended CONNECT).
    {
      let stream = connect_stream(Version::H2).await;
      let (conn, driver) = H2ClientConnection::new::<N>(stream, &H2Options::client()).unwrap();
      spawn_detached(Box::pin(async move {
        let _ = driver.await;
      }));
      let scheme = if use_tls { "https" } else { "http" };
      let req = Request::get(&format!("{scheme}://localhost/echo"))
        .unwrap()
        .with_upgrade("echo")
        .unwrap();
      let H2Switch::Switched(head, mut tunnel) = conn.open_tunnel(req).await.unwrap() else {
        panic!("expected H2 200 switch");
      };
      assert_eq!(head.status(), StatusCode::OK);
      assert!(head.fields().get("upgrade").is_none());
      assert_eq!(head.fields().get("x-proto"), Some(b"echo".as_slice()));

      tunnel.write_all(b"ping-h2").await.unwrap();
      tunnel.flush().await.unwrap();
      let mut reply = [0u8; 7];
      tunnel.read_exact(&mut reply).await.unwrap();
      assert_eq!(&reply, b"ping-h2");
      tunnel.close().await.unwrap();
      drop(tunnel);
      drop(conn);
    }

    // 3. WebSocket over BOTH HTTP/1.1 and HTTP/2 (`into_websocket`).
    #[cfg(feature = "websocket")]
    {
      use fulmar_reactor::{ClientOptions as WsClientOptions, CloseCode, Message, client as ws_h1};

      // HTTP/1.1 WebSocket
      let stream = connect_stream(Version::Http11).await;
      let (mut ws, _resp) =
        ws_h1::<N::Runtime, _>(stream, "localhost", "/ws", WsClientOptions::new())
          .await
          .unwrap();
      ws.send_text("h1").await.unwrap();
      match ws.next().await {
        Some(Ok(Message::Text(t))) => assert_eq!(AsRef::<str>::as_ref(&t), "ws:h1"),
        other => panic!("unexpected H1 ws reply: {other:?}"),
      }
      ws.close(CloseCode::Normal, "done").await.unwrap();

      // HTTP/2 WebSocket (RFC 8441)
      let stream = connect_stream(Version::H2).await;
      let (conn, driver) = H2ClientConnection::new::<N>(stream, &H2Options::client()).unwrap();
      spawn_detached(Box::pin(async move {
        let _ = driver.await;
      }));
      let ws_scheme = if use_tls { "wss" } else { "ws" };
      let (mut ws, _head) = conn
        .connect_websocket::<N::Runtime>(
          &format!("{ws_scheme}://localhost/ws"),
          WsClientOptions::new(),
        )
        .await
        .unwrap();
      ws.send_text("h2").await.unwrap();
      match ws.next().await {
        Some(Ok(Message::Text(t))) => assert_eq!(AsRef::<str>::as_ref(&t), "ws:h2"),
        other => panic!("unexpected H2 ws reply: {other:?}"),
      }
      ws.close(CloseCode::Normal, "done").await.unwrap();
      drop(ws);
      drop(conn);
    }

    stop.trigger();
    done.wait().await;

    let vers = seen_versions.lock().unwrap();
    assert_eq!(
      vers.as_slice(),
      &[Some(Version::Http11), Some(Version::H2)],
      "Upgraded::info().version() must report Http11 and H2"
    );
  }
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_same_request_over_both_tokio() {
  shared::run_the_same_request_over_both::<agnostic_net::tokio::Net, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn the_same_request_over_both_smol() {
  smol::block_on(shared::run_the_same_request_over_both::<
    agnostic_net::smol::Net,
    _,
  >(|fut| {
    smol::spawn(fut).detach();
  }));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn the_same_answer_over_both_tokio() {
  shared::run_the_same_answer_over_both::<agnostic_net::tokio::Net, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn the_same_answer_over_both_smol() {
  smol::block_on(shared::run_the_same_answer_over_both::<
    agnostic_net::smol::Net,
    _,
  >(|fut| {
    smol::spawn(fut).detach();
  }));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn one_program_for_both_tokio() {
  shared::run_one_program_for_both::<agnostic_net::tokio::Net, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn one_program_for_both_smol() {
  smol::block_on(
    shared::run_one_program_for_both::<agnostic_net::smol::Net, _>(|fut| {
      smol::spawn(fut).detach();
    }),
  );
}

#[cfg(all(
  feature = "tokio",
  any(feature = "tls-ring", feature = "tls-aws-lc-rs")
))]
#[tokio::test]
async fn alpn_decides_tokio() {
  shared::run_alpn_decides::<agnostic_net::tokio::Net, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[cfg(all(feature = "smol", any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
#[test]
fn alpn_decides_smol() {
  smol::block_on(shared::run_alpn_decides::<agnostic_net::smol::Net, _>(
    |fut| {
      smol::spawn(fut).detach();
    },
  ));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn prior_knowledge_tokio() {
  shared::run_prior_knowledge::<agnostic_net::tokio::Net, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn prior_knowledge_smol() {
  smol::block_on(shared::run_prior_knowledge::<agnostic_net::smol::Net, _>(
    |fut| {
      smol::spawn(fut).detach();
    },
  ));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn stopping_loses_no_answer_tokio() {
  shared::run_stopping_loses_no_answer::<agnostic_net::tokio::Net, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn stopping_loses_no_answer_smol() {
  smol::block_on(shared::run_stopping_loses_no_answer::<
    agnostic_net::smol::Net,
    _,
  >(|fut| {
    smol::spawn(fut).detach();
  }));
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn an_upgrade_in_either_version_tokio() {
  shared::run_an_upgrade_in_either_version::<agnostic_net::tokio::Net, _>(|fut| {
    tokio::spawn(fut);
  })
  .await;
}

#[cfg(feature = "smol")]
#[test]
fn an_upgrade_in_either_version_smol() {
  smol::block_on(shared::run_an_upgrade_in_either_version::<
    agnostic_net::smol::Net,
    _,
  >(|fut| {
    smol::spawn(fut).detach();
  }));
}

/// Through `ClientHandle`, an HTTP/2 `Body::channel` keeps moving in the background while the
/// caller holds the `Response` without polling the response body.
#[cfg(feature = "tokio")]
#[tokio::test]
async fn a_channel_moves_by_itself() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, Body, BodyLength, Bytes, ClientOptions, Request, Response, StatusCode, serve,
    tokio::{ClientHandle, Exchange, ServeOptions, ServerOptions},
  };
  use std::net::{Ipv4Addr, SocketAddr};

  let listener = <agnostic_net::tokio::Net as agnostic_net::Net>::TcpListener::bind(
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
  )
  .await
  .unwrap();
  let addr = listener.local_addr().unwrap();
  let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

  let srv = tokio::spawn(serve::<agnostic_net::tokio::Net, _, _, _>(
    listener,
    ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap()),
    |exchange: Exchange| async move {
      let (req, resp) = exchange.into_parts();
      // Send 200 OK head immediately, then keep reading the client's upload channel and echo it.
      let mut writer = resp
        .start(
          Response::new(StatusCode::OK).map_body(|_| ()),
          BodyLength::Unknown,
        )
        .await
        .unwrap();
      let all = req.into_body().collect(64 * 1024).await.unwrap();
      writer.send(Bytes::from(all)).await.unwrap();
      writer.finish(None).await.unwrap();
    },
    async move {
      let _ = stop_rx.await;
    },
  ));

  let client = ClientHandle::new(ClientOptions::new().with_h2_prior_knowledge(true)).unwrap();
  let (mut tx, body) = Body::channel(16 * 1024);
  let url = format!("http://127.0.0.1:{}/duplex", addr.port());

  // `send_request` resolves as soon as the 200 OK head arrives, while `tx` is still open.
  let response = client
    .send_request(Request::post(&url).unwrap().with_body(body))
    .await
    .unwrap();
  assert_eq!(response.status(), StatusCode::OK);

  // Hold `response` WITHOUT polling its body while sending more pieces on `tx`: over HTTP/2, the
  // background driver pumps the channel by itself!
  tx.send(Bytes::from(b"first-".to_vec())).await.unwrap();
  tx.send(Bytes::from(b"second-".to_vec())).await.unwrap();
  tx.send(Bytes::from(b"third".to_vec())).await.unwrap();
  tx.finish(None);

  let echoed = response.into_body().collect(64 * 1024).await.unwrap();
  assert_eq!(echoed, b"first-second-third");

  drop(client);
  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

/// Validates HTTP/2 options on `ClientOptions`, `ClientHandle::new`, and `ServerOptions::with_h2`,
/// plus caller `tcp_override()` preservation alongside late `fulmar_http::h2::tcp_options()` defaults.
#[cfg(feature = "tokio")]
#[test]
fn the_options_are_checked() {
  use fulmar_http::{
    AcceptorOptions, ClientOptions, DialOptions, TcpOptions, Version, h2,
    tokio::{ClientHandle, ServerOptions},
  };

  // Defaults.
  let def = ClientOptions::new();
  assert_eq!(def.versions(), &[Version::H2, Version::Http11]);
  assert!(!def.h2_prior_knowledge());

  // Empty versions.
  let err = ClientHandle::new(ClientOptions::new().with_versions(&[])).unwrap_err();
  assert_eq!(err.option(), "versions");

  // Duplicate versions.
  let err =
    ClientHandle::new(ClientOptions::new().with_versions(&[Version::H2, Version::H2])).unwrap_err();
  assert_eq!(err.option(), "versions");
  let err =
    ClientHandle::new(ClientOptions::new().with_versions(&[Version::Http11, Version::Http11]))
      .unwrap_err();
  assert_eq!(err.option(), "versions");

  // Unsupported versions (`Http10`, `H3`).
  let err = ClientHandle::new(ClientOptions::new().with_versions(&[Version::Http10])).unwrap_err();
  assert_eq!(err.option(), "versions");
  let err = ClientHandle::new(ClientOptions::new().with_versions(&[Version::H3])).unwrap_err();
  assert_eq!(err.option(), "versions");

  // `h2_prior_knowledge` without `Version::H2` in `versions`.
  let err = ClientHandle::new(
    ClientOptions::new()
      .with_versions(&[Version::Http11])
      .with_h2_prior_knowledge(true),
  )
  .unwrap_err();
  assert_eq!(err.option(), "h2_prior_knowledge");

  // Invalid `h2::Options` refused on both client and server.
  let bad_h2 = h2::Options::client().with_max_concurrent_streams(0);
  let err = ClientHandle::new(ClientOptions::new().with_h2(bad_h2)).unwrap_err();
  assert_eq!(err.option(), "max_concurrent_streams");

  let bad_srv_h2 = h2::Options::server().with_connection_window(1024);
  let err = ServerOptions::new(AcceptorOptions::new())
    .unwrap()
    .with_h2(bad_srv_h2)
    .unwrap_err();
  assert_eq!(err.option(), "connection_window");

  // Re-exported `h2::{KeepAlive, Scheduling, tcp_options}` construct cleanly, and caller-provided
  // TCP options are preserved (when unset, default client/server apply `h2::tcp_options()`'s
  // `TCP_NOTSENT_LOWAT` only once a connection negotiates HTTP/2).
  let _ka = h2::KeepAlive::new(std::time::Duration::from_secs(30));
  let _sched = h2::Scheduling::Share;
  let custom_tcp = TcpOptions::new().with_nodelay(false);
  let custom_dial = DialOptions::new().with_tcp(custom_tcp);
  let custom_accept = AcceptorOptions::new().with_tcp(custom_tcp);
  assert_eq!(custom_dial.tcp_override(), Some(&custom_tcp));
  assert!(DialOptions::new().tcp_override().is_none());
  assert_eq!(custom_accept.tcp_override(), Some(&custom_tcp));
  assert!(AcceptorOptions::new().tcp_override().is_none());
  assert!(ClientHandle::new(ClientOptions::new().with_dial(custom_dial)).is_ok());
  assert!(ServerOptions::new(custom_accept).is_ok());
  assert!(h2::tcp_options().nodelay());
  assert_eq!(h2::tcp_options().notsent_lowat(), Some(131_072));
}

/// Verifies `examples/signed_api.rs` runs unchanged against a `serve` endpoint speaking HTTP/1.1
/// and against one speaking HTTP/2 (over TLS when enabled, and plain HTTP/1.1).
#[cfg(feature = "tokio")]
#[tokio::test]
async fn signed_api_over_either_version() {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, Response, StatusCode, serve,
    tokio::{Exchange, ServeOptions, ServerOptions},
  };
  use std::net::{Ipv4Addr, SocketAddr};

  let listener = <agnostic_net::tokio::Net as agnostic_net::Net>::TcpListener::bind(
    SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
  )
  .await
  .unwrap();
  let addr = listener.local_addr().unwrap();
  let (stop_tx, stop_rx) = tokio::sync::oneshot::channel::<()>();

  let srv = tokio::spawn(serve::<agnostic_net::tokio::Net, _, _, _>(
    listener,
    ServeOptions::new(ServerOptions::new(AcceptorOptions::new()).unwrap()),
    |exchange: Exchange| async move {
      let (req, resp) = exchange.into_parts();
      assert_eq!(
        req.head().fields().get("x-api-key"),
        Some(b"demo-secret-key".as_slice())
      );
      let path = req.head().path().to_owned();
      let _ = req.into_body().collect(64 * 1024).await.unwrap();
      let answer = match path.as_str() {
        "/v1/status" => Response::new(StatusCode::OK)
          .with_field("content-type", "application/json")
          .unwrap()
          .with_body("{\"ok\":true}"),
        "/v1/submit" => Response::new(StatusCode::OK)
          .with_field("content-type", "application/json")
          .unwrap()
          .with_body("{\"id\":\"ord1\"}"),
        _ => Response::new(StatusCode::BAD_REQUEST)
          .with_field("x-reason", "invalid")
          .unwrap()
          .with_body("bad"),
      };
      let _ = resp.respond(answer).await;
    },
    async move {
      let _ = stop_rx.await;
    },
  ));

  let origin = format!("http://127.0.0.1:{}", addr.port());
  assert_eq!(signed_api::run(&origin).await.unwrap(), 3);

  let _ = stop_tx.send(());
  assert_eq!(srv.await.unwrap(), 0);
}

/// Verifies the blocking client speaks HTTP/1.1 alone even when `h2` is enabled, and refuses a
/// version list that omits HTTP/1.1.
#[cfg(feature = "blocking")]
#[test]
fn the_blocking_client_stays_with_http11() {
  use fulmar_http::{ClientOptions, Request, StatusCode, Version, blocking::Client};
  use std::{
    io::{Read as _, Write as _},
    net::TcpListener,
    thread,
  };

  // Refuses `[Version::H2]` alone.
  let err = Client::new(ClientOptions::new().with_versions(&[Version::H2])).unwrap_err();
  assert_eq!(err.option(), "versions");

  // Default options (`[Version::H2, Version::Http11]`) and even `h2_prior_knowledge(true)` stay
  // on HTTP/1.1 over plain TCP.
  let listener = TcpListener::bind("127.0.0.1:0").unwrap();
  let addr = listener.local_addr().unwrap();
  let srv = thread::spawn(move || {
    let (mut sock, _) = listener.accept().unwrap();
    let mut buf = [0u8; 512];
    let n = sock.read(&mut buf).unwrap();
    let text = String::from_utf8_lossy(&buf[..n]);
    assert!(
      text.starts_with("GET /blk HTTP/1.1\r\n"),
      "blocking client must speak HTTP/1.1, got: {text:?}"
    );
    sock
      .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 3\r\n\r\nh1!")
      .unwrap();
  });

  let client = Client::new(ClientOptions::new().with_h2_prior_knowledge(true)).unwrap();
  let resp = client
    .send_request(Request::get(&format!("http://{addr}/blk")).unwrap())
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).unwrap(), b"h1!");
  srv.join().unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h2_exchange_limits_inform_peer_closed_request_mut_and_unanswered_drop() {
  use agnostic_net::{TcpListener as _, TcpStream as _};
  use fulmar_h2::{ClientConnection as H2ClientConnection, Options as H2Options};
  use fulmar_http::{
    AcceptorOptions, Body, Bytes, ConnectInfo, ErrorKind, Fields, Limit, Limits, Phase, Request,
    Response, ServerConnection, ServerOptions, StatusCode, Timeouts, Wait,
  };
  use fulmar_net::NetStream;
  use std::{
    net::{Ipv4Addr, SocketAddr},
    time::Duration,
  };
  use tokio::{sync::oneshot, time::timeout};

  type TokioNet = agnostic_net::tokio::Net;

  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
  let addr = listener.local_addr().unwrap();
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
    .unwrap()
    .with_limits(
      Limits::server()
        .with_max_body_bytes(Some(8))
        .with_max_interim(1),
    )
    .with_timeouts(Timeouts::server().with_body(Some(Duration::from_secs(30))));

  let (tighten_tx, tighten_rx) = oneshot::channel::<()>();
  let (pc_ready_tx, pc_ready_rx) = oneshot::channel::<()>();
  let (pc_done_tx, pc_done_rx) = oneshot::channel::<()>();
  let tighten_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(tighten_tx)));
  let pc_ready_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(pc_ready_tx)));
  let pc_done_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(pc_done_tx)));

  let srv = tokio::spawn({
    let tighten_tx = std::sync::Arc::clone(&tighten_tx);
    let pc_ready_tx = std::sync::Arc::clone(&pc_ready_tx);
    let pc_done_tx = std::sync::Arc::clone(&pc_done_tx);
    async move {
      let (tcp, _) = listener.accept().await.unwrap();
      let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
      let mut handlers = Vec::new();
      while let Some(mut ex) = conn.next_request().await.unwrap() {
        let path = ex.request().head().path().to_owned();
        let tighten_tx = std::sync::Arc::clone(&tighten_tx);
        let pc_ready_tx = std::sync::Arc::clone(&pc_ready_tx);
        let pc_done_tx = std::sync::Arc::clone(&pc_done_tx);
        handlers.push(tokio::spawn(async move {
          match path.as_str() {
            "/tighten-inline" => {
              ex.set_max_body(Some(4));
              let (req, resp) = ex.into_parts();
              let err = req
                .into_body()
                .collect(64)
                .await
                .expect_err("5-byte inlined body must exceed set_max_body(Some(4))");
              assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
              resp
                .respond(Response::new(StatusCode::CONTENT_TOO_LARGE))
                .await
                .unwrap();
            }
            "/tighten" => {
              ex.set_max_body(Some(4));
              ex.set_limit_for(Wait::ResponseHead, Some(Duration::from_millis(1)));
              if let Some(tx) = tighten_tx.lock().unwrap().take() {
                let _ = tx.send(());
              }
              let err = loop {
                match ex.request_mut().body_mut().data().await {
                  Some(Ok(_)) => {}
                  Some(Err(err)) => break err,
                  None => panic!("5-byte body must exceed set_max_body(Some(4))"),
                }
              };
              assert_eq!(err.kind(), ErrorKind::Refused(Limit::Body));
              let (_req, resp) = ex.into_parts();
              let _ = resp
                .respond(Response::new(StatusCode::CONTENT_TOO_LARGE))
                .await;
            }
            "/raise" => {
              ex.set_max_body(None);
              ex.set_limit_for(Wait::ResponseHead, Some(Duration::from_millis(1)));
              let mut body = Vec::new();
              while let Some(chunk) = ex.request_mut().body_mut().data().await {
                body.extend_from_slice(&chunk.unwrap());
              }
              assert_eq!(body.len(), 32);
              let (_req, resp) = ex.into_parts();
              resp
                .respond(Response::new(StatusCode::OK).with_body(format!("raised:{}", body.len())))
                .await
                .unwrap();
            }
            "/body-timeout" => {
              ex.set_limit_for(Wait::Body, Some(Duration::from_millis(60)));
              let mut saw_first = false;
              let err = loop {
                match ex.request_mut().body_mut().data().await {
                  Some(Ok(chunk)) => {
                    if !chunk.is_empty() {
                      saw_first = true;
                    }
                  }
                  Some(Err(err)) => break err,
                  None => panic!("stalled H2 body must time out"),
                }
              };
              assert!(saw_first);
              assert_eq!(err.kind(), ErrorKind::Timeout(Phase::Body));
              let (_req, resp) = ex.into_parts();
              let _ = resp
                .respond(Response::new(StatusCode::REQUEST_TIMEOUT))
                .await;
            }
            "/inform" => {
              let (_req, mut resp) = ex.into_parts();
              let mut hints = Fields::new();
              hints.append("link", "</a.css>; rel=preload").unwrap();
              for bad in [
                StatusCode::CONTINUE,
                StatusCode::SWITCHING_PROTOCOLS,
                StatusCode::OK,
              ] {
                let err = resp.inform(bad, &hints).await.unwrap_err();
                assert_eq!(err.kind(), ErrorKind::InvalidMessage, "status {bad}");
              }
              resp
                .inform(StatusCode::EARLY_HINTS, &hints)
                .await
                .expect("first 103 must succeed");
              let err = resp
                .inform(StatusCode::EARLY_HINTS, &hints)
                .await
                .expect_err("second 103 exceeds max_interim(1)");
              assert_eq!(err.kind(), ErrorKind::InvalidMessage);
              resp
                .respond(Response::new(StatusCode::OK).with_body("informed"))
                .await
                .unwrap();
            }
            "/peer-closed" => {
              let (_req, mut resp) = ex.into_parts();
              assert!(
                timeout(Duration::from_millis(30), resp.peer_closed())
                  .await
                  .is_err(),
                "peer_closed must remain pending while H2 stream is open"
              );
              if let Some(tx) = pc_ready_tx.lock().unwrap().take() {
                let _ = tx.send(());
              }
              timeout(Duration::from_secs(3), resp.peer_closed())
                .await
                .expect("peer_closed must resolve after client cancels stream");
              if let Some(tx) = pc_done_tx.lock().unwrap().take() {
                let _ = tx.send(());
              }
            }
            "/drop-exchange" => {
              drop(ex);
            }
            "/drop-responder" => {
              let (_req, resp) = ex.into_parts();
              drop(resp);
            }
            "/after-500" => {
              let (_req, resp) = ex.into_parts();
              resp
                .respond(Response::new(StatusCode::OK).with_body("still-alive"))
                .await
                .unwrap();
            }
            other => panic!("unexpected path {other}"),
          }
        }));
      }
      for h in handlers {
        h.await.unwrap();
      }
    }
  });

  let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
    .await
    .unwrap();
  let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
  let (client, driver) = H2ClientConnection::new::<TokioNet>(stream, &H2Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  // 1a. Tighten max_body (4 vs 5 eagerly inlined bytes in one request).
  {
    let resp = client
      .send_request(
        Request::post(&format!("http://127.0.0.1:{}/tighten-inline", addr.port()))
          .unwrap()
          .with_body("hello"),
      )
      .await
      .unwrap();
    assert_eq!(resp.status(), StatusCode::CONTENT_TOO_LARGE);
  }

  // 1b. Tighten max_body (4 vs 5 streamed bytes).
  {
    let (mut tx, body) = Body::channel(4);
    let req_task = tokio::spawn({
      let client = client.clone();
      async move {
        client
          .send_request(
            Request::post(&format!("http://127.0.0.1:{}/tighten", addr.port()))
              .unwrap()
              .with_body(body),
          )
          .await
      }
    });
    tx.send(Bytes::from(b"he".to_vec())).await.unwrap();
    tighten_rx.await.unwrap();
    let _ = tx.send(Bytes::from(b"llo".to_vec())).await;
    tx.finish(None);
    let resp = req_task.await.unwrap().unwrap();
    assert_eq!(resp.status(), StatusCode::CONTENT_TOO_LARGE);
  }

  // 2. Disable max_body (None vs 32 bytes) and read via request_mut().
  let resp = client
    .send_request(
      Request::post(&format!("http://127.0.0.1:{}/raise", addr.port()))
        .unwrap()
        .with_body(vec![b'b'; 32]),
    )
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"raised:32");

  // 3. Per-exchange Wait::Body timeout (60 ms vs 30 s).
  let (mut tx, body) = Body::channel(4);
  let req_task = tokio::spawn({
    let client = client.clone();
    async move {
      client
        .send_request(
          Request::post(&format!("http://127.0.0.1:{}/body-timeout", addr.port()))
            .unwrap()
            .with_body(body),
        )
        .await
    }
  });
  tx.send(Bytes::from(b"hi".to_vec())).await.unwrap();
  let resp = timeout(Duration::from_secs(3), req_task)
    .await
    .expect("body timeout response")
    .unwrap()
    .unwrap();
  assert_eq!(resp.status(), StatusCode::REQUEST_TIMEOUT);
  drop(tx);

  // 4. Responder::inform (103 + rejections + max_interim).
  let resp = client
    .send_request(Request::get(&format!("http://127.0.0.1:{}/inform", addr.port())).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"informed");

  // 5. Responder::peer_closed on client cancellation/reset.
  {
    let mut req_fut = Box::pin(client.send_request(
      Request::get(&format!("http://127.0.0.1:{}/peer-closed", addr.port())).unwrap(),
    ));
    tokio::select! {
      _ = &mut req_fut => panic!("server must not answer /peer-closed"),
      res = pc_ready_rx => res.unwrap(),
    }
    drop(req_fut);
    timeout(Duration::from_secs(3), pc_done_rx)
      .await
      .expect("server peer_closed must resolve")
      .unwrap();
  }

  // 6. Unanswered Exchange drop and Responder drop both produce 500, and H2 connection continues.
  for path in ["/drop-exchange", "/drop-responder"] {
    let resp = client
      .send_request(Request::get(&format!("http://127.0.0.1:{}{path}", addr.port())).unwrap())
      .await
      .unwrap();
    assert_eq!(
      resp.status(),
      StatusCode::INTERNAL_SERVER_ERROR,
      "unanswered {path} must yield 500"
    );
  }

  let resp = client
    .send_request(Request::get(&format!("http://127.0.0.1:{}/after-500", addr.port())).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"still-alive");

  client.shutdown();
  drop(client);
  drv.await.unwrap().unwrap();
  srv.await.unwrap();
}

#[cfg(feature = "tokio")]
#[tokio::test]
async fn h2_upgrade_rewrites_101_strips_connection_fields_and_recovers_on_refusal() {
  use agnostic_net::{TcpListener as _, TcpStream as _};
  use fulmar_h2::{ClientConnection as H2ClientConnection, Options as H2Options, Switch};
  use fulmar_http::{
    AcceptorOptions, ConnectInfo, ErrorKind, Request, Response, ServerConnection, ServerOptions,
    StatusCode, Version,
  };
  use fulmar_net::NetStream;
  use futures_util::io::{AsyncReadExt as _, AsyncWriteExt as _};
  use std::net::{Ipv4Addr, SocketAddr};

  type TokioNet = agnostic_net::tokio::Net;

  let listener =
    <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
      .await
      .unwrap();
  let addr = listener.local_addr().unwrap();
  let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
    .unwrap()
    .with_h2(H2Options::server().with_extended_connect(true))
    .unwrap();

  let srv = tokio::spawn(async move {
    let (tcp, _) = listener.accept().await.unwrap();
    let mut conn = ServerConnection::accept(tcp, &options).await.unwrap();
    let mut handlers = Vec::new();
    while let Some(ex) = conn.next_request().await.unwrap() {
      let path = ex.request().head().path().to_owned();
      handlers.push(tokio::spawn(async move {
        let (_req, resp) = ex.into_parts();
        match path.as_str() {
          "/tunnel" => {
            let reply = Response::new(StatusCode::SWITCHING_PROTOCOLS)
              .with_field("upgrade", "echo")
              .unwrap()
              .with_field("connection", "upgrade")
              .unwrap()
              .with_field("x-keep", "yes")
              .unwrap()
              .map_body(|_| ());
            let mut upgraded = resp.upgrade(reply).await.unwrap();
            assert_eq!(upgraded.info().version(), Some(Version::H2));
            let mut buf = [0u8; 5];
            upgraded.read_exact(&mut buf).await.unwrap();
            assert_eq!(&buf, b"h2-up");
            upgraded.write_all(b"ok-h2").await.unwrap();
            upgraded.close().await.unwrap();
          }
          "/recover" => {
            let err = resp
              .upgrade(Response::new(StatusCode::SWITCHING_PROTOCOLS).map_body(|_| ()))
              .await
              .expect_err("upgrade on GET must fail");
            assert_eq!(err.error().kind(), ErrorKind::InvalidMessage);
            let recovered = err
              .into_responder()
              .expect("refused upgrade on GET must return responder");
            recovered
              .respond(Response::new(StatusCode::OK).with_body("recovered"))
              .await
              .unwrap();
          }
          "/into-error" => {
            let err = resp
              .upgrade(Response::new(StatusCode::SWITCHING_PROTOCOLS).map_body(|_| ()))
              .await
              .expect_err("upgrade on GET must fail");
            let inner = err.into_error();
            assert_eq!(inner.kind(), ErrorKind::InvalidMessage);
          }
          other => panic!("unexpected path {other}"),
        }
      }));
    }
    for h in handlers {
      h.await.unwrap();
    }
  });

  let tcp = <TokioNet as agnostic_net::Net>::TcpStream::connect(addr)
    .await
    .unwrap();
  let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
  let (client, driver) = H2ClientConnection::new::<TokioNet>(stream, &H2Options::client()).unwrap();
  let drv = tokio::spawn(driver);

  // 1. Responder::upgrade on H2 rewrites 101 -> 200 and strips upgrade/connection while keeping x-keep.
  let Switch::Switched(head, mut tun) = client
    .open_tunnel(
      Request::get(&format!("http://127.0.0.1:{}/tunnel", addr.port()))
        .unwrap()
        .with_upgrade("echo")
        .unwrap(),
    )
    .await
    .unwrap()
  else {
    panic!("expected Switched");
  };
  assert_eq!(head.status(), StatusCode::OK);
  assert_eq!(head.fields().get("x-keep"), Some(b"yes".as_slice()));
  assert!(
    head.fields().get("upgrade").is_none(),
    "H2 upgrade response must omit upgrade header: {:?}",
    head.fields()
  );
  assert!(
    head.fields().get("connection").is_none(),
    "H2 upgrade response must omit connection header: {:?}",
    head.fields()
  );
  tun.write_all(b"h2-up").await.unwrap();
  tun.close().await.unwrap();
  let mut reply = Vec::new();
  tun.read_to_end(&mut reply).await.unwrap();
  assert_eq!(reply, b"ok-h2");
  drop(tun);

  // 2. UpgradeError::into_responder recovers and sends 200 OK.
  let resp = client
    .send_request(Request::get(&format!("http://127.0.0.1:{}/recover", addr.port())).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::OK);
  assert_eq!(resp.into_body().collect(64).await.unwrap(), b"recovered");

  // 3. UpgradeError::into_error returns InvalidMessage (and drops responder -> 500).
  let resp = client
    .send_request(Request::get(&format!("http://127.0.0.1:{}/into-error", addr.port())).unwrap())
    .await
    .unwrap();
  assert_eq!(resp.status(), StatusCode::INTERNAL_SERVER_ERROR);

  client.shutdown();
  drop(client);
  drv.await.unwrap().unwrap();
  srv.await.unwrap();
}
