//! Live TCP echo server driving `fulmar_h1::ServerConnection` over `tokio`
//! for HTTP/1.1 conformance (`h1spec`, wire smuggling probes, proxies, and
//! client keep-alive suites).
#![forbid(unsafe_code)]

use agnostic_net::TcpListener as _;
use fulmar_h1::{
  ConnectInfo, ErrorKind, Limits, Net, NetStream, Request, Response, ServerConnection,
  ServerOptions,
};
use fulmar_proto::StatusCode;
use std::{
  env,
  net::{Ipv4Addr, SocketAddr},
  sync::Arc,
};

type TokioNet = agnostic_net::tokio::Net;

const MAX_BODY: usize = 2 * 1024 * 1024;

/// Returns `true` if the request carries any `expect` field containing an
/// empty list or any expectation token other than `100-continue`.
fn has_unknown_expect(req: &Request) -> bool {
  for value in req.head().fields().get_all("expect") {
    let mut saw_any = false;
    for part in value.split(|&b| b == b',') {
      let token = part.trim_ascii();
      if token.is_empty() {
        continue;
      }
      saw_any = true;
      if !token.eq_ignore_ascii_case(b"100-continue") {
        return true;
      }
    }
    if !saw_any {
      return true;
    }
  }
  false
}

async fn handle_connection(
  tcp: agnostic_net::tokio::TcpStream,
  peer_addr: SocketAddr,
  options: Arc<ServerOptions>,
) {
  let _ = agnostic_net::TcpStream::set_nodelay(&tcp, true);
  let stream = NetStream::plain(tcp, ConnectInfo::new(peer_addr));
  let mut conn = ServerConnection::<TokioNet>::new(stream, &options);

  while let Ok(Some(exchange)) = conn.next_request().await {
    let (req, resp) = exchange.into_parts();

    if has_unknown_expect(&req) {
      let answer = Response::new(StatusCode::EXPECTATION_FAILED)
        .with_field("connection", "close")
        .expect("valid static connection header");
      let _ = resp.respond(answer).await;
      continue;
    }

    match req.into_body().collect(MAX_BODY).await {
      Ok(body) => {
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body(body))
          .await;
      }
      Err(err) => {
        let status = match err.kind() {
          ErrorKind::Refused(_) => Some(StatusCode::CONTENT_TOO_LARGE),
          ErrorKind::Timeout(_) => Some(StatusCode::REQUEST_TIMEOUT),
          ErrorKind::Protocol => Some(StatusCode::BAD_REQUEST),
          _ => None,
        };
        if let Some(status) = status {
          let answer = Response::new(status)
            .with_field("connection", "close")
            .expect("valid static connection header");
          let _ = resp.respond(answer).await;
        } else {
          drop(resp);
        }
      }
    }
  }
}

#[tokio::main]
async fn main() {
  let port: u16 = env::args()
    .nth(1)
    .or_else(|| env::var("PORT").ok())
    .unwrap_or_else(|| "8080".to_owned())
    .parse()
    .expect("valid TCP port");
  let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
  let listener = <TokioNet as Net>::TcpListener::bind(addr)
    .await
    .expect("bind h1-driver-server listener");
  let options = Arc::new(
    ServerOptions::new().with_limits(Limits::server().with_max_body_bytes(Some(MAX_BODY as u64))),
  );
  eprintln!("h1-driver-server listening on http://{addr}");

  loop {
    match listener.accept().await {
      Ok((tcp, peer_addr)) => {
        let options = Arc::clone(&options);
        tokio::spawn(handle_connection(tcp, peer_addr, options));
      }
      Err(err) => {
        eprintln!("accept error: {err}");
      }
    }
  }
}
