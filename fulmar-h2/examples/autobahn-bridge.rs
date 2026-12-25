//! HTTP/1.1-to-HTTP/2 Extended `CONNECT` WebSocket bridge for the Autobahn TestSuite.
//!
//! Autobahn speaks HTTP/1.1 Upgrade only. This bridge translates an HTTP/1.1 WebSocket Upgrade
//! on one side into an RFC 8441 Extended `CONNECT` stream over `fulmar-h2` on the other,
//! forwarding `sec-websocket-*` headers and relaying raw frame bytes in both directions with
//! half-close semantics.
//!
//! Usage:
//! - `autobahn-bridge server [ADDR]` (default `127.0.0.1:9004`): accepts HTTP/1.1 WebSocket
//!   connections from Autobahn's `fuzzingclient`, translates each into an Extended `CONNECT`
//!   over an internal `fulmar-h2` connection, and serves them with `ServerConnection` +
//!   `Responder::into_websocket`.
//! - `autobahn-bridge client [ADDR]` (default `127.0.0.1:9001`): runs Autobahn's test cases
//!   from `ClientConnection::connect_websocket` through an internal `ServerConnection` +
//!   `Responder::upgrade` bridge to Autobahn's `fuzzingserver` at `ADDR`.
#![forbid(unsafe_code)]

use agnostic_net::{Net, TcpListener as _, TcpStream as _};
use fulmar_h2::{ClientConnection, Options, ServerConnection, Switch, Tunnel};
use fulmar_net::NetStream;
use fulmar_proto::{ConnectInfo, Request, Response, StatusCode, Timeouts};
use fulmar_reactor::{
  AcceptOptions, ClientOptions, Error as ReactorError, Message,
  proto::{
    connection::EncodeError,
    negotiation::{DeflateOffer, ServerDeflateConfig, accept_deflate_offer},
  },
};
use futures_util::{AsyncRead, AsyncWrite, AsyncWriteExt};
use std::{env, future::poll_fn, io, net::SocketAddr, pin::Pin, task::Poll};
use tokio::{
  io::{AsyncRead as TokioAsyncRead, AsyncWrite as TokioAsyncWrite, ReadBuf},
  net::{TcpListener as TokioListener, TcpStream as TokioTcp},
};

type TokioNet = agnostic_net::tokio::Net;
type TokioRt = agnostic_lite::tokio::TokioRuntime;

const DEFAULT_SERVER_ADDR: &str = "127.0.0.1:9004";
const DEFAULT_CLIENT_ADDR: &str = "127.0.0.1:9001";
const AGENT: &str = "fulmar-h2";
const MAX_MESSAGE: usize = 256 * 1024 * 1024;
const MAX_H1_HEAD: usize = 64 * 1024;
const WS_GUID: &[u8] = b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
const FIXED_WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

/// Computes `base64(SHA-1(key || WS_GUID))` per RFC 6455 §1.3.
fn websocket_accept_key(key: &str) -> String {
  let mut msg = Vec::with_capacity(key.len() + WS_GUID.len() + 72);
  msg.extend_from_slice(key.trim().as_bytes());
  msg.extend_from_slice(WS_GUID);

  let bit_len = (msg.len() as u64).wrapping_mul(8);
  msg.push(0x80);
  while msg.len() % 64 != 56 {
    msg.push(0);
  }
  msg.extend_from_slice(&bit_len.to_be_bytes());

  let mut h = [
    0x6745_2301u32,
    0xEFCD_AB89u32,
    0x98BA_DCFEu32,
    0x1032_5476u32,
    0xC3D2_E1F0u32,
  ];
  let mut w = [0u32; 80];

  for chunk in msg.chunks_exact(64) {
    for (i, word) in chunk.chunks_exact(4).enumerate() {
      w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
    }
    for i in 16..80 {
      w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
    }

    let [mut a, mut b, mut c, mut d, mut e] = h;
    for (i, &wi) in w.iter().enumerate() {
      let (f, k) = match i {
        0..=19 => ((b & c) | ((!b) & d), 0x5A82_7999u32),
        20..=39 => (b ^ c ^ d, 0x6ED9_EBA1u32),
        40..=59 => ((b & c) | (b & d) | (c & d), 0x8F1B_BCDC_u32),
        _ => (b ^ c ^ d, 0xCA62_C1D6u32),
      };
      let temp = a
        .rotate_left(5)
        .wrapping_add(f)
        .wrapping_add(e)
        .wrapping_add(k)
        .wrapping_add(wi);
      e = d;
      d = c;
      c = b.rotate_left(30);
      b = a;
      a = temp;
    }

    h[0] = h[0].wrapping_add(a);
    h[1] = h[1].wrapping_add(b);
    h[2] = h[2].wrapping_add(c);
    h[3] = h[3].wrapping_add(d);
    h[4] = h[4].wrapping_add(e);
  }

  let mut digest = [0u8; 20];
  for (i, word) in h.iter().enumerate() {
    digest[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
  }
  base64_encode(&digest)
}

fn base64_encode(input: &[u8]) -> String {
  const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
  for chunk in input.chunks(3) {
    let b0 = u32::from(chunk[0]);
    let b1 = if chunk.len() > 1 {
      u32::from(chunk[1])
    } else {
      0
    };
    let b2 = if chunk.len() > 2 {
      u32::from(chunk[2])
    } else {
      0
    };
    let triple = (b0 << 16) | (b1 << 8) | b2;
    out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
    out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
    if chunk.len() > 1 {
      out.push(TABLE[((triple >> 6) & 0x3F) as usize] as char);
    } else {
      out.push('=');
    }
    if chunk.len() > 2 {
      out.push(TABLE[(triple & 0x3F) as usize] as char);
    } else {
      out.push('=');
    }
  }
  out
}

async fn tokio_read_once(tcp: &mut TokioTcp, buf: &mut [u8]) -> io::Result<usize> {
  poll_fn(|cx| {
    let mut rb = ReadBuf::new(buf);
    match TokioAsyncRead::poll_read(Pin::new(&mut *tcp), cx, &mut rb) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(Ok(())) => Poll::Ready(Ok(rb.filled().len())),
      Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
    }
  })
  .await
}

async fn tokio_write_all(tcp: &mut TokioTcp, mut src: &[u8]) -> io::Result<()> {
  while !src.is_empty() {
    let n = poll_fn(|cx| TokioAsyncWrite::poll_write(Pin::new(&mut *tcp), cx, src)).await?;
    if n == 0 {
      return Err(io::Error::from(io::ErrorKind::WriteZero));
    }
    src = &src[n..];
  }
  poll_fn(|cx| TokioAsyncWrite::poll_flush(Pin::new(&mut *tcp), cx)).await
}

struct ParsedH1Head {
  start_line: String,
  headers: Vec<(String, String)>,
  leftover: Vec<u8>,
}

async fn read_h1_head(tcp: &mut TokioTcp) -> io::Result<ParsedH1Head> {
  let mut acc = Vec::with_capacity(1024);
  let mut scratch = [0u8; 4096];
  let end_pos = loop {
    if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
    if acc.len() >= MAX_H1_HEAD {
      return Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "HTTP/1.1 head exceeds 64 KiB",
      ));
    }
    let n = tokio_read_once(tcp, &mut scratch).await?;
    if n == 0 {
      return Err(io::Error::from(io::ErrorKind::UnexpectedEof));
    }
    acc.extend_from_slice(&scratch[..n]);
  };

  let head_str = String::from_utf8_lossy(&acc[..end_pos]).into_owned();
  let leftover = acc[end_pos + 4..].to_vec();
  let mut lines = head_str.split("\r\n");
  let start_line = lines
    .next()
    .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "missing HTTP/1.1 start line"))?
    .to_owned();
  let mut headers = Vec::new();
  for line in lines {
    if let Some((name, val)) = line.split_once(':') {
      headers.push((name.trim().to_ascii_lowercase(), val.trim().to_owned()));
    }
  }
  Ok(ParsedH1Head {
    start_line,
    headers,
    leftover,
  })
}

/// Bidirectionally relays raw octets between a `tokio::net::TcpStream` and a `fulmar_h2::Tunnel`,
/// propagating half-close in both directions and flushing the tunnel whenever TCP has no more
/// immediately ready bytes.
async fn relay_tcp_and_tunnel(mut tcp: TokioTcp, mut tunnel: Tunnel) {
  let mut buf_t2h = vec![0u8; 64 * 1024];
  let mut pos_a = 0usize;
  let mut len_a = 0usize;
  let mut tcp_eof = false;
  let mut tun_closed = false;
  let mut tun_dirty = false;

  let mut buf_h2t = vec![0u8; 64 * 1024];
  let mut pos_b = 0usize;
  let mut len_b = 0usize;
  let mut tun_eof = false;
  let mut tcp_closed = false;

  poll_fn(|cx| {
    loop {
      let mut progressed = false;

      // 1. Read from TCP when buffer A is empty.
      if !tcp_eof && pos_a == len_a {
        let mut rb = ReadBuf::new(&mut buf_t2h);
        match TokioAsyncRead::poll_read(Pin::new(&mut tcp), cx, &mut rb) {
          Poll::Ready(Ok(())) => {
            let n = rb.filled().len();
            if n == 0 {
              tcp_eof = true;
            } else {
              pos_a = 0;
              len_a = n;
            }
            progressed = true;
          }
          Poll::Ready(Err(_)) => {
            tcp_eof = true;
            progressed = true;
          }
          Poll::Pending => {}
        }
      }

      // 2. Write buffer A to Tunnel, or close Tunnel on TCP EOF.
      if !tun_closed {
        if pos_a < len_a {
          match AsyncWrite::poll_write(Pin::new(&mut tunnel), cx, &buf_t2h[pos_a..len_a]) {
            Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
              tun_closed = true;
              tcp_eof = true;
              progressed = true;
            }
            Poll::Ready(Ok(n)) => {
              pos_a += n;
              tun_dirty = true;
              progressed = true;
            }
            Poll::Pending => {}
          }
        } else if tcp_eof {
          match AsyncWrite::poll_close(Pin::new(&mut tunnel), cx) {
            Poll::Ready(_) => {
              tun_closed = true;
              tun_dirty = false;
              progressed = true;
            }
            Poll::Pending => {}
          }
        }
      }

      // 3. Read from Tunnel when buffer B is empty.
      if !tun_eof && pos_b == len_b {
        match AsyncRead::poll_read(Pin::new(&mut tunnel), cx, &mut buf_h2t) {
          Poll::Ready(Ok(0)) => {
            tun_eof = true;
            progressed = true;
          }
          Poll::Ready(Ok(n)) => {
            pos_b = 0;
            len_b = n;
            progressed = true;
          }
          Poll::Ready(Err(_)) => {
            tun_eof = true;
            progressed = true;
          }
          Poll::Pending => {}
        }
      }

      // 4. Write buffer B to TCP, or shutdown TCP on Tunnel EOF.
      if !tcp_closed {
        if pos_b < len_b {
          match TokioAsyncWrite::poll_write(Pin::new(&mut tcp), cx, &buf_h2t[pos_b..len_b]) {
            Poll::Ready(Ok(0)) | Poll::Ready(Err(_)) => {
              tcp_closed = true;
              tun_eof = true;
              progressed = true;
            }
            Poll::Ready(Ok(n)) => {
              pos_b += n;
              progressed = true;
            }
            Poll::Pending => {}
          }
        } else if tun_eof {
          match TokioAsyncWrite::poll_shutdown(Pin::new(&mut tcp), cx) {
            Poll::Ready(_) => {
              tcp_closed = true;
              progressed = true;
            }
            Poll::Pending => {}
          }
        }
      }

      if tun_closed && tcp_closed {
        return Poll::Ready(());
      }

      if !progressed {
        // Flush any buffered bytes below 16 KiB in the tunnel before parking so small frames go out
        // immediately.
        if tun_dirty && !tun_closed {
          let _ = AsyncWrite::poll_flush(Pin::new(&mut tunnel), cx);
          tun_dirty = false;
        }
        return Poll::Pending;
      }
    }
  })
  .await;
}

fn h2_client_options() -> Options {
  Options::client()
    .with_max_concurrent_streams(256)
    .with_connection_window(16 * 1024 * 1024)
    .with_stream_window(4 * 1024 * 1024)
    .with_max_stream_window(8 * 1024 * 1024)
    .with_timeouts(
      Timeouts::client()
        .with_idle(None)
        .with_body(None)
        .with_write(None),
    )
}

fn h2_server_options() -> Options {
  Options::server()
    .with_extended_connect(true)
    .with_max_concurrent_streams(256)
    .with_connection_window(16 * 1024 * 1024)
    .with_stream_window(4 * 1024 * 1024)
    .with_max_stream_window(8 * 1024 * 1024)
    .with_keep_alive(None)
    .with_timeouts(
      Timeouts::server()
        .with_idle(None)
        .with_body(None)
        .with_write(None),
    )
}

async fn make_internal_h2_pair() -> (
  ClientConnection,
  tokio::task::JoinHandle<Result<(), fulmar_proto::Error>>,
  ServerConnection<TokioNet>,
) {
  let listener = <TokioNet as Net>::TcpListener::bind("127.0.0.1:0")
    .await
    .expect("bind internal H2 listener");
  let addr: SocketAddr = listener.local_addr().expect("internal local_addr");
  let connect_fut = <TokioNet as Net>::TcpStream::connect(addr);
  let accept_fut = listener.accept();
  let (cli_res, srv_res) = futures_util::future::join(connect_fut, accept_fut).await;
  let cli_tcp = cli_res.expect("internal H2 connect");
  let (srv_tcp, peer) = srv_res.expect("internal H2 accept");
  let _ = cli_tcp.set_nodelay(true);
  let _ = srv_tcp.set_nodelay(true);

  let c_stream = NetStream::plain(cli_tcp, ConnectInfo::new(Some(addr)));
  let s_stream = NetStream::plain(srv_tcp, ConnectInfo::new(Some(peer)));
  let (client, driver) =
    ClientConnection::new::<TokioNet>(c_stream, &h2_client_options()).expect("client new");
  let drv = tokio::spawn(driver);
  let server =
    ServerConnection::<TokioNet>::new(s_stream, &h2_server_options()).expect("server new");
  (client, drv, server)
}

// =========================================================================
// Mode 1: `server [ADDR]` — H1 fuzzingclient -> bridge -> our H2 server
// =========================================================================

async fn run_server_mode(listen_addr: &str) {
  let listener = TokioListener::bind(listen_addr)
    .await
    .expect("bind autobahn-bridge server");
  eprintln!("autobahn-bridge server listening on ws://{listen_addr}");

  let (h2_client, _drv, mut h2_server) = make_internal_h2_pair().await;

  // Drive our `fulmar-h2` server echoing every WebSocket stream via `Responder::into_websocket`.
  tokio::spawn(async move {
    loop {
      match h2_server.next_request().await {
        Ok(Some(exchange)) => {
          tokio::spawn(async move {
            let (req, responder) = exchange.into_parts();
            let deflate_cfg = ServerDeflateConfig::new();
            let use_deflate = accept_deflate_offer(
              req.head().fields().get_all("sec-websocket-extensions"),
              &deflate_cfg,
            )
            .is_some();
            let accept_opts = AcceptOptions::new()
              .with_max_message_size(MAX_MESSAGE)
              .with_deflate(deflate_cfg);
            let mut ws = match responder.into_websocket::<TokioRt>(accept_opts).await {
              Ok(ws) => ws,
              Err(err) => {
                let suggested = err.suggested_response();
                if let Some(resp) = err.into_responder() {
                  let _ = resp.respond(suggested).await;
                }
                return;
              }
            };

            while let Some(result) = ws.next().await {
              let message = match result {
                Ok(msg) => msg,
                Err(_) => break,
              };
              if use_deflate {
                let compressed = match &message {
                  Message::Text(text) => ws.send_text_compressed(text).await,
                  Message::Binary(data) => ws.send_binary_compressed(data).await,
                };
                match compressed {
                  Ok(()) => continue,
                  Err(ReactorError::Encode(EncodeError::CompressionUnavailable)) => {}
                  Err(_) => break,
                }
              }
              if ws.send(message).await.is_err() {
                break;
              }
            }
          });
        }
        Ok(None) => break,
        Err(err) => {
          eprintln!("internal H2 server ended: {err}");
          break;
        }
      }
    }
  });

  loop {
    match listener.accept().await {
      Ok((tcp, _peer)) => {
        let _ = tcp.set_nodelay(true);
        let h2_client = h2_client.clone();
        let fallback_host = listen_addr.to_owned();
        tokio::spawn(async move {
          if let Err(err) = bridge_h1_client_to_h2_server(tcp, h2_client, &fallback_host).await {
            eprintln!("server bridge connection ended: {err}");
          }
        });
      }
      Err(err) => eprintln!("accept error: {err}"),
    }
  }
}

async fn bridge_h1_client_to_h2_server(
  mut tcp: TokioTcp,
  h2_client: ClientConnection,
  fallback_host: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let head = read_h1_head(&mut tcp).await?;
  let mut parts = head.start_line.split_whitespace();
  let _method = parts.next().unwrap_or("");
  let target = parts.next().unwrap_or("/");

  let host = head
    .headers
    .iter()
    .find(|(k, _)| k == "host")
    .map_or(fallback_host, |(_, v)| v.as_str());
  let ws_key = head
    .headers
    .iter()
    .find(|(k, _)| k == "sec-websocket-key")
    .map(|(_, v)| v.as_str())
    .unwrap_or("");

  let uri = format!("http://{host}{target}");
  let mut req = Request::get(&uri)?.with_upgrade("websocket")?;
  for (name, val) in &head.headers {
    if matches!(
      name.as_str(),
      "sec-websocket-version" | "sec-websocket-protocol" | "sec-websocket-extensions" | "origin"
    ) {
      req = req.with_field(name, val)?;
    }
  }

  match h2_client.open_tunnel(req).await? {
    Switch::Switched(resp_head, mut tunnel) => {
      let accept = websocket_accept_key(ws_key);
      let mut h1_resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\n\
         Upgrade: websocket\r\n\
         Connection: Upgrade\r\n\
         Sec-WebSocket-Accept: {accept}\r\n"
      );
      for field in resp_head.fields().iter() {
        let name = field.name();
        if matches!(name, "sec-websocket-protocol" | "sec-websocket-extensions")
          && let Ok(val) = std::str::from_utf8(field.value())
        {
          h1_resp.push_str(name);
          h1_resp.push_str(": ");
          h1_resp.push_str(val);
          h1_resp.push_str("\r\n");
        }
      }
      h1_resp.push_str("\r\n");
      tokio_write_all(&mut tcp, h1_resp.as_bytes()).await?;

      if !head.leftover.is_empty() {
        tunnel.write_all(&head.leftover).await?;
        tunnel.flush().await?;
      }
      relay_tcp_and_tunnel(tcp, tunnel).await;
    }
    Switch::Refused(resp) => {
      let code = resp.head().status().code();
      let mut h1_resp = format!(
        "HTTP/1.1 {code} Refused\r\n\
         Content-Length: 0\r\n\
         Connection: close\r\n"
      );
      if let Some(ver) = resp.head().fields().get("sec-websocket-version")
        && let Ok(ver_str) = std::str::from_utf8(ver)
      {
        h1_resp.push_str("Sec-WebSocket-Version: ");
        h1_resp.push_str(ver_str);
        h1_resp.push_str("\r\n");
      }
      h1_resp.push_str("\r\n");
      let _ = tokio_write_all(&mut tcp, h1_resp.as_bytes()).await;
    }
  }
  Ok(())
}

// =========================================================================
// Mode 2: `client [ADDR]` — our H2 client -> bridge -> H1 fuzzingserver
// =========================================================================

fn ws_client_options() -> ClientOptions {
  ClientOptions::new()
    .with_max_message_size(MAX_MESSAGE)
    .with_deflate(DeflateOffer::new())
}

async fn run_client_mode(target_addr: &str) {
  let (h2_client, drv, mut h2_server) = make_internal_h2_pair().await;
  let target = target_addr.to_owned();

  let bridge_task = tokio::spawn(async move {
    loop {
      match h2_server.next_request().await {
        Ok(Some(exchange)) => {
          let target = target.clone();
          tokio::spawn(async move {
            if let Err(err) = bridge_h2_client_to_h1_server(exchange, &target).await {
              eprintln!("client bridge stream ended: {err}");
            }
          });
        }
        Ok(None) => break,
        Err(err) => {
          eprintln!("client bridge H2 server ended: {err}");
          break;
        }
      }
    }
  });

  let count = get_case_count(&h2_client, target_addr)
    .await
    .expect("getCaseCount");
  eprintln!("autobahn-bridge client: running {count} cases against ws://{target_addr}");

  for case in 1..=count {
    let url = format!("ws://{target_addr}/runCase?case={case}&agent={AGENT}");
    if let Err(err) = run_client_case(&h2_client, &url).await {
      eprintln!("case {case} ended: {err}");
    }
  }

  if let Err(err) = update_reports(&h2_client, target_addr).await {
    eprintln!("updateReports failed: {err}");
  }

  h2_client.shutdown();
  drop(h2_client);
  let _ = drv.await;
  let _ = bridge_task.await;
  eprintln!("autobahn-bridge client: done");
}

async fn bridge_h2_client_to_h1_server(
  exchange: fulmar_h2::Exchange,
  target_addr: &str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  let (req, responder) = exchange.into_parts();
  let mut tcp = TokioTcp::connect(target_addr).await?;
  let _ = tcp.set_nodelay(true);

  let path = req.head().path_and_query();
  let host = req.head().authority();
  let mut h1_req = format!(
    "GET {path} HTTP/1.1\r\n\
     Host: {host}\r\n\
     Upgrade: websocket\r\n\
     Connection: Upgrade\r\n\
     Sec-WebSocket-Key: {FIXED_WS_KEY}\r\n"
  );
  for field in req.head().fields().iter() {
    let name = field.name();
    if matches!(
      name,
      "sec-websocket-version" | "sec-websocket-protocol" | "sec-websocket-extensions" | "origin"
    ) && let Ok(val) = std::str::from_utf8(field.value())
    {
      h1_req.push_str(name);
      h1_req.push_str(": ");
      h1_req.push_str(val);
      h1_req.push_str("\r\n");
    }
  }
  h1_req.push_str("\r\n");
  tokio_write_all(&mut tcp, h1_req.as_bytes()).await?;

  let h1_resp = read_h1_head(&mut tcp).await?;
  let status_code = h1_resp
    .start_line
    .split_whitespace()
    .nth(1)
    .and_then(|s| s.parse::<u16>().ok())
    .unwrap_or(502);

  if status_code != 101 {
    let status = StatusCode::new(status_code).unwrap_or(StatusCode::BAD_GATEWAY);
    let _ = responder.respond(Response::new(status)).await;
    return Ok(());
  }

  let mut resp = Response::new(StatusCode::OK);
  for (name, val) in &h1_resp.headers {
    if matches!(
      name.as_str(),
      "sec-websocket-protocol" | "sec-websocket-extensions"
    ) {
      resp.head_mut().fields_mut().append(name, val)?;
    }
  }
  let mut tunnel = responder.upgrade(resp.map_body(|_| ())).await?;
  if !h1_resp.leftover.is_empty() {
    tunnel.write_all(&h1_resp.leftover).await?;
    tunnel.flush().await?;
  }
  relay_tcp_and_tunnel(tcp, tunnel).await;
  Ok(())
}

async fn get_case_count(
  client: &ClientConnection,
  target_addr: &str,
) -> Result<u32, Box<dyn std::error::Error>> {
  let url = format!("ws://{target_addr}/getCaseCount");
  let (mut ws, _head) = client
    .connect_websocket::<TokioRt>(&url, ws_client_options())
    .await?;
  let mut count = 0u32;
  while let Some(result) = ws.next().await {
    match result {
      Ok(Message::Text(text)) => {
        count = text.trim().parse().unwrap_or(0);
      }
      Ok(Message::Binary(_)) => {}
      Err(_) => break,
    }
  }
  Ok(count)
}

async fn run_client_case(
  client: &ClientConnection,
  url: &str,
) -> Result<(), Box<dyn std::error::Error>> {
  let (mut ws, resp_head) = client
    .connect_websocket::<TokioRt>(url, ws_client_options())
    .await?;
  let use_deflate = resp_head.fields().contains("sec-websocket-extensions");

  while let Some(result) = ws.next().await {
    let message = match result {
      Ok(msg) => msg,
      Err(_) => break,
    };
    if use_deflate {
      let compressed = match &message {
        Message::Text(text) => ws.send_text_compressed(text).await,
        Message::Binary(data) => ws.send_binary_compressed(data).await,
      };
      match compressed {
        Ok(()) => continue,
        Err(ReactorError::Encode(EncodeError::CompressionUnavailable)) => {}
        Err(_) => break,
      }
    }
    if ws.send(message).await.is_err() {
      break;
    }
  }
  Ok(())
}

async fn update_reports(
  client: &ClientConnection,
  target_addr: &str,
) -> Result<(), Box<dyn std::error::Error>> {
  let url = format!("ws://{target_addr}/updateReports?agent={AGENT}");
  let (mut ws, _head) = client
    .connect_websocket::<TokioRt>(&url, ws_client_options())
    .await?;
  while let Some(result) = ws.next().await {
    if result.is_err() {
      break;
    }
  }
  Ok(())
}

#[tokio::main]
async fn main() {
  // Self-verify RFC 6455 §1.3 accept-key derivation at startup.
  assert_eq!(
    websocket_accept_key(FIXED_WS_KEY),
    "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
  );

  let mut args = env::args().skip(1);
  match args.next().as_deref() {
    Some("server") => {
      let addr = args
        .next()
        .unwrap_or_else(|| DEFAULT_SERVER_ADDR.to_owned());
      run_server_mode(&addr).await;
    }
    Some("client") => {
      let addr = args
        .next()
        .unwrap_or_else(|| DEFAULT_CLIENT_ADDR.to_owned());
      run_client_mode(&addr).await;
    }
    _ => {
      eprintln!("usage: autobahn-bridge <server [ADDR] | client [ADDR]>");
      std::process::exit(2);
    }
  }
}
