//! HTTP/1.1 interoperability server built on [`fulmar_http::serve`].
//!
//! Usage:
//! `h1-interop-server <port> [--tls <cert.pem> <key.pem>] [--idle-ms <ms>]`
//!
//! Routes:
//! - `GET  /health`           -> `200 OK` (`ok\n`)
//! - `GET  /fixed/<n>`        -> `200 OK` with exact `Content-Length: <n>` deterministic body
//! - `GET  /stream/<n>`       -> `200 OK` chunked (`Transfer-Encoding: chunked`) deterministic body
//! - `HEAD /head`             -> `200 OK` with `Content-Length: 13`, `X-Head-Check: yes`, no body
//! - `GET  /204`              -> `204 No Content`, no body
//! - `GET  /304`              -> `304 Not Modified` with `ETag: "v1"`, no body
//! - `POST /echo`             -> `200 OK` echoing request body (triggers `100 Continue` if asked)
//! - `POST /expect-refuse`    -> `417 Expectation Failed` (`Connection: close`) without reading body
//! - `GET  /headers`          -> `200 OK` returning the number of request header lines received
//! - `POST /refuse-mid`       -> reads >= 16 KiB of upload, then replies `413 Content Too Large`
//! - `GET  /slow-download`    -> streams 4 MiB slowly so a client can disconnect mid-download
//! - `GET  /count/<tag>`      -> counts distinct peer addresses and requests for `<tag>`
//! - `GET  /stats/<tag>`      -> returns `<distinct_conns> <requests>\n` for `<tag>`
//! - `POST /reset/<tag>`      -> clears counters for `<tag>`
#![forbid(unsafe_code)]

#[cfg(not(feature = "tokio"))]
fn main() {}

#[cfg(feature = "tokio")]
#[tokio::main]
async fn main() {
  app::run().await;
}

#[cfg(feature = "tokio")]
mod app {
  use agnostic_net::TcpListener as _;
  use fulmar_http::{
    AcceptorOptions, BodyLength, Bytes, Limits, Method, Response, StatusCode, Timeouts, serve,
    tokio::{Exchange, ServeOptions, ServerOptions},
  };
  use std::{
    collections::{HashMap, HashSet},
    env,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
  };

  type TokioNet = agnostic_net::tokio::Net;

  const MAX_BODY: usize = 4 * 1024 * 1024;
  const STREAM_CHUNK: usize = 16 * 1024;
  const SLOW_TOTAL: usize = 4 * 1024 * 1024;
  const SLOW_CHUNK: usize = 32 * 1024;
  const REFUSE_AFTER: usize = 16 * 1024;

  #[derive(Default)]
  struct TagStats {
    peers: HashSet<SocketAddr>,
    requests: u64,
  }

  type SharedStats = Arc<Mutex<HashMap<String, TagStats>>>;

  fn pattern_slice(offset: usize, len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
      let byte = 33u8.wrapping_add(((offset + i) % 93) as u8);
      out.push(byte);
    }
    out
  }

  fn has_expect_100_continue(req: &fulmar_http::Request) -> bool {
    for value in req.head().fields().get_all("expect") {
      for part in value.split(|&b| b == b',') {
        if part.trim_ascii().eq_ignore_ascii_case(b"100-continue") {
          return true;
        }
      }
    }
    false
  }

  fn path_only(raw: &str) -> &str {
    raw.split('?').next().unwrap_or(raw)
  }

  async fn handle_exchange(exchange: Exchange, stats: SharedStats) {
    let peer = exchange.info().peer();
    let (req, responder) = exchange.into_parts();
    let method = req.head().method().clone();
    let path = path_only(req.head().path()).to_owned();

    if path == "/health" {
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body("ok\n"))
        .await;
      return;
    }

    if path == "/head" && method == Method::HEAD {
      let answer = Response::new(StatusCode::OK)
        .with_field("content-length", "13")
        .expect("static content-length")
        .with_field("x-head-check", "yes")
        .expect("static x-head-check");
      let _ = responder.respond(answer).await;
      return;
    }

    if path == "/204" {
      let _ = responder
        .respond(Response::new(StatusCode::NO_CONTENT))
        .await;
      return;
    }

    if path == "/304" {
      let answer = Response::new(StatusCode::NOT_MODIFIED)
        .with_field("etag", "\"v1\"")
        .expect("static etag");
      let _ = responder.respond(answer).await;
      return;
    }

    if path == "/headers" {
      let count = req.head().fields().len();
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body(format!("{count}\n")))
        .await;
      return;
    }

    if let Some(size_str) = path.strip_prefix("/fixed/")
      && let Ok(n) = size_str.parse::<usize>()
      && n <= MAX_BODY
    {
      let body = pattern_slice(0, n.saturating_sub(1));
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body(body))
        .await;
      return;
    }

    if let Some(size_str) = path.strip_prefix("/stream/")
      && let Ok(n) = size_str.parse::<usize>()
      && n <= MAX_BODY
    {
      let head = Response::new(StatusCode::OK).map_body(|_| ());
      let Ok(mut writer) = responder.start(head, BodyLength::Unknown).await else {
        return;
      };
      let mut sent = 0usize;
      while sent < n {
        let take = (n - sent).min(STREAM_CHUNK);
        let chunk = Bytes::from(pattern_slice(sent, take));
        if writer.send(chunk).await.is_err() {
          return;
        }
        sent += take;
      }
      let _ = writer.finish(None).await;
      return;
    }

    if path == "/echo" {
      let saw_expect = has_expect_100_continue(&req);
      let Ok(body) = req.into_body().collect(MAX_BODY).await else {
        let answer = Response::new(StatusCode::BAD_REQUEST)
          .with_field("connection", "close")
          .expect("static connection");
        let _ = responder.respond(answer).await;
        return;
      };
      let mut answer = Response::new(StatusCode::OK)
        .with_field("x-received-bytes", body.len().to_string())
        .expect("numeric x-received-bytes");
      if saw_expect {
        answer = answer
          .with_field("x-saw-expect", "1")
          .expect("static x-saw-expect");
      }
      let _ = responder.respond(answer.with_body(body)).await;
      return;
    }

    if path == "/expect-refuse" {
      if !has_expect_100_continue(&req) {
        let answer = Response::new(StatusCode::BAD_REQUEST)
          .with_field("connection", "close")
          .expect("static connection")
          .with_body("missing expect\n");
        let _ = responder.respond(answer).await;
        return;
      }
      // Deliberately do not read `req.into_body()` so `100 Continue` is never emitted.
      let answer = Response::new(StatusCode::EXPECTATION_FAILED)
        .with_field("connection", "close")
        .expect("static connection")
        .with_body("expect refused\n");
      let _ = responder.respond(answer).await;
      return;
    }

    if path == "/refuse-mid" {
      let mut incoming = req.into_body();
      let mut seen = 0usize;
      while seen < REFUSE_AFTER {
        match incoming.data().await {
          Some(Ok(chunk)) => seen += chunk.len(),
          Some(Err(_)) | None => break,
        }
      }
      drop(incoming);
      let answer = Response::new(StatusCode::CONTENT_TOO_LARGE)
        .with_field("connection", "close")
        .expect("static connection")
        .with_body("refused mid-upload\n");
      let _ = responder.respond(answer).await;
      return;
    }

    if path == "/slow-download" {
      let head = Response::new(StatusCode::OK).map_body(|_| ());
      let Ok(mut writer) = responder
        .start(head, BodyLength::Exact(SLOW_TOTAL as u64))
        .await
      else {
        return;
      };
      let mut sent = 0usize;
      while sent < SLOW_TOTAL {
        let take = (SLOW_TOTAL - sent).min(SLOW_CHUNK);
        let chunk = Bytes::from(pattern_slice(sent, take));
        if writer.send(chunk).await.is_err() {
          return;
        }
        sent += take;
        if sent >= 64 * 1024 {
          tokio::time::sleep(Duration::from_millis(25)).await;
        }
      }
      let _ = writer.finish(None).await;
      return;
    }

    if let Some(tag) = path.strip_prefix("/count/") {
      let count = {
        let mut map = stats.lock().expect("stats lock");
        let entry = map.entry(tag.to_owned()).or_default();
        if let Some(addr) = peer {
          entry.peers.insert(addr);
        }
        entry.requests += 1;
        entry.requests
      };
      let mut answer = Response::new(StatusCode::OK);
      if let Some(addr) = peer {
        answer = answer
          .with_field("x-peer-port", addr.port().to_string())
          .expect("numeric peer port");
      }
      let _ = responder
        .respond(answer.with_body(format!("{count}\n")))
        .await;
      return;
    }

    if let Some(tag) = path.strip_prefix("/stats/") {
      let (conns, reqs) = {
        let map = stats.lock().expect("stats lock");
        map
          .get(tag)
          .map_or((0usize, 0u64), |entry| (entry.peers.len(), entry.requests))
      };
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body(format!("{conns} {reqs}\n")))
        .await;
      return;
    }

    if let Some(tag) = path.strip_prefix("/reset/") {
      stats.lock().expect("stats lock").remove(tag);
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body("ok\n"))
        .await;
      return;
    }

    let _ = responder
      .respond(Response::new(StatusCode::NOT_FOUND).with_body("not found\n"))
      .await;
  }

  #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
  fn build_tls_server(cert_path: &str, key_path: &str) -> fulmar_http::TlsServer {
    use fulmar_http::{TlsServer, Version};
    use fulmar_tls::rustls::{
      crypto::Identity,
      pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };

    let certs: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(cert_path)
      .expect("open certificate PEM")
      .collect::<Result<Vec<_>, _>>()
      .expect("parse certificate PEM");
    let key = PrivateKeyDer::from_pem_file(key_path).expect("parse private key PEM");
    let identity = Arc::new(Identity::from_cert_chain(certs).expect("valid certificate chain"));
    let config = fulmar_tls::server_config_builder()
      .with_no_client_auth()
      .with_single_cert(identity, key)
      .expect("valid TLS server certificate and key");
    TlsServer::from_config(config, &[Version::Http11]).expect("valid HTTP/1.1 TlsServer")
  }

  pub(super) async fn run() {
    let mut args = env::args().skip(1);
    let port: u16 = args
      .next()
      .expect("usage: h1-interop-server <port> [--tls <cert.pem> <key.pem>] [--idle-ms <ms>]")
      .parse()
      .expect("valid TCP port");

    let mut tls_pair: Option<(String, String)> = None;
    let mut idle_ms: Option<u64> = None;

    while let Some(arg) = args.next() {
      match arg.as_str() {
        "--tls" => {
          let cert = args.next().expect("--tls requires <cert.pem> <key.pem>");
          let key = args.next().expect("--tls requires <cert.pem> <key.pem>");
          tls_pair = Some((cert, key));
        }
        "--idle-ms" => {
          let val: u64 = args
            .next()
            .expect("--idle-ms requires <ms>")
            .parse()
            .expect("valid idle ms");
          idle_ms = Some(val);
        }
        other => {
          eprintln!("unknown argument: {other}");
          std::process::exit(2);
        }
      }
    }

    let accept = match tls_pair {
      None => AcceptorOptions::new(),
      Some((cert, key)) => {
        #[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
        {
          AcceptorOptions::new().with_tls(build_tls_server(&cert, &key))
        }
        #[cfg(not(any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
        {
          let _ = (cert, key);
          eprintln!("--tls requires building with `tls-ring` or `tls-aws-lc-rs`");
          std::process::exit(2);
        }
      }
    };

    let limits = Limits::server().with_max_body_bytes(Some(MAX_BODY as u64));
    let mut timeouts = Timeouts::server();
    if let Some(ms) = idle_ms {
      timeouts = timeouts.with_idle(Some(Duration::from_millis(ms)));
    }

    let server_options = ServerOptions::new(accept)
      .expect("valid ServerOptions")
      .with_limits(limits)
      .with_timeouts(timeouts);
    #[cfg(feature = "h2")]
    let server_options = server_options.with_h2_prior_knowledge(false);

    let listener = <TokioNet as agnostic_net::Net>::TcpListener::bind(SocketAddr::from((
      Ipv4Addr::LOCALHOST,
      port,
    )))
    .await
    .expect("bind h1-interop-server listener");
    let bound = listener.local_addr().expect("local addr");
    eprintln!("h1-interop-server listening on {bound} (idle_ms={idle_ms:?})");

    let stats: SharedStats = Arc::new(Mutex::new(HashMap::new()));
    let serve_options = ServeOptions::new(server_options);
    let _ = serve::<TokioNet, _, _, _>(
      listener,
      serve_options,
      move |exchange| handle_exchange(exchange, Arc::clone(&stats)),
      async {
        let _ = tokio::signal::ctrl_c().await;
      },
    )
    .await;
  }
}
