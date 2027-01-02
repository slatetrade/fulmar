//! Loopback dual-listener HTTP/1.1 + HTTP/2 + WebSocket + Upgrade server and 5-minute restart supervisor.

use crate::{
  hash::{MAX_BODY_BYTES, STREAM_CHUNK_BYTES, SeededStream, Sha256, seeded_sha256_hex},
  metrics::Counters,
  runtime::{SoakRuntime, StopSignal},
};
use agnostic_net::{Net, TcpListener as _};
use fulmar_http::{
  AcceptOptions, AcceptorOptions, BodyLength, Bytes, Exchange, Limits, Response, ServeOptions,
  ServerOptions, StatusCode, Timeouts, TlsServer, h2::Options as H2Options, serve,
};
use fulmar_reactor::CloseCode;
use futures_util::{
  future::{Either, select},
  io::{AsyncReadExt as _, AsyncWriteExt as _},
};
use std::{
  net::{Ipv4Addr, SocketAddr},
  pin::pin,
  sync::{
    Arc,
    atomic::{AtomicBool, AtomicU16, AtomicU64, Ordering},
  },
  time::Duration,
};

/// Shared live endpoints and restart state published by the server supervisor.
pub(crate) struct ServerEndpoints {
  plain_port: AtomicU16,
  tls_port: AtomicU16,
  generation: AtomicU64,
  restarting: AtomicBool,
}

impl ServerEndpoints {
  pub(crate) fn new() -> Self {
    Self {
      plain_port: AtomicU16::new(0),
      tls_port: AtomicU16::new(0),
      generation: AtomicU64::new(0),
      restarting: AtomicBool::new(false),
    }
  }

  pub(crate) fn plain_port(&self) -> u16 {
    self.plain_port.load(Ordering::Acquire)
  }

  pub(crate) fn tls_port(&self) -> u16 {
    self.tls_port.load(Ordering::Acquire)
  }

  pub(crate) fn generation(&self) -> u64 {
    self.generation.load(Ordering::Acquire)
  }

  pub(crate) fn is_restarting(&self) -> bool {
    self.restarting.load(Ordering::Acquire)
  }

  fn publish(&self, plain: u16, tls: u16) {
    self.plain_port.store(plain, Ordering::Release);
    self.tls_port.store(tls, Ordering::Release);
    self.generation.fetch_add(1, Ordering::AcqRel);
  }
}

fn parse_query_u64(query: &str, key: &str) -> Option<u64> {
  for pair in query.split('&') {
    if let Some((k, v)) = pair.split_once('=')
      && k == key
    {
      return v.parse::<u64>().ok();
    }
  }
  None
}

async fn stream_seeded_body<R: SoakRuntime>(
  mut writer: fulmar_http::BodyWriter<R::Net>,
  seed: u64,
  total_len: usize,
) {
  let mut stream = SeededStream::new(seed);
  let mut rem = total_len;
  while rem > 0 {
    let take = rem.min(STREAM_CHUNK_BYTES);
    let mut chunk = vec![0u8; take];
    stream.fill(&mut chunk);
    if writer.send(Bytes::from(chunk)).await.is_err() {
      return;
    }
    rem -= take;
  }
  let _ = writer.finish(None).await;
}

async fn handle_exchange<R: SoakRuntime>(exchange: Exchange<R::Net>, stop_signal: StopSignal) {
  let (request, responder) = exchange.into_parts();
  let pq = request.head().path_and_query().to_owned();
  let (path, query) = pq.split_once('?').unwrap_or((pq.as_str(), ""));

  match path {
    "/small" | "/download" => {
      let seed = parse_query_u64(query, "s").unwrap_or(1);
      let len = (parse_query_u64(query, "n").unwrap_or(64) as usize).min(MAX_BODY_BYTES);
      let chunked = parse_query_u64(query, "chunked").unwrap_or(0) != 0;
      let expected_hex = seeded_sha256_hex(seed, len);
      let Ok(resp) = Response::new(StatusCode::OK).with_field("x-body-hash", &expected_hex) else {
        return;
      };
      let body_len = if chunked {
        BodyLength::Unknown
      } else {
        BodyLength::Exact(len as u64)
      };
      let Ok(writer) = responder.start(resp.map_body(|_| ()), body_len).await else {
        return;
      };
      stream_seeded_body::<R>(writer, seed, len).await;
    }

    "/close-conn" => {
      let seed = parse_query_u64(query, "s").unwrap_or(1);
      let len = (parse_query_u64(query, "n").unwrap_or(128) as usize).min(64 * 1024);
      let expected_hex = seeded_sha256_hex(seed, len);
      let mut body = vec![0u8; len];
      SeededStream::new(seed).fill(&mut body);
      let Ok(resp) = Response::new(StatusCode::OK)
        .with_field("x-body-hash", &expected_hex)
        .and_then(|r| r.with_field("connection", "close"))
      else {
        return;
      };
      let _ = responder.respond(resp.with_body(body)).await;
    }

    "/echo" => {
      let resp_seed = parse_query_u64(query, "s").unwrap_or(1);
      let resp_len = (parse_query_u64(query, "rn").unwrap_or(0) as usize).min(MAX_BODY_BYTES);
      let pause_ms = parse_query_u64(query, "pause_ms").unwrap_or(0).min(5_000);
      let chunked = parse_query_u64(query, "chunked").unwrap_or(0) != 0;

      let mut incoming = request.into_body();
      let mut up_hasher = Sha256::new();
      let mut paused = false;
      let mut read_bytes: usize = 0;

      while let Some(item) = incoming.data().await {
        let Ok(chunk) = item else {
          return;
        };
        up_hasher.update(&chunk);
        read_bytes = read_bytes.saturating_add(chunk.len());
        if pause_ms > 0 && !paused && read_bytes >= 32 * 1024 {
          paused = true;
          let _ = select(
            pin!(R::sleep(Duration::from_millis(pause_ms))),
            pin!(stop_signal.wait()),
          )
          .await;
        }
      }

      let up_hex = up_hasher.finish_hex();
      let down_hex = seeded_sha256_hex(resp_seed, resp_len);
      let Ok(resp) = Response::new(StatusCode::OK)
        .with_field("x-upload-hash", &up_hex)
        .and_then(|r| r.with_field("x-body-hash", &down_hex))
      else {
        return;
      };
      let body_len = if chunked {
        BodyLength::Unknown
      } else {
        BodyLength::Exact(resp_len as u64)
      };
      let Ok(writer) = responder.start(resp.map_body(|_| ()), body_len).await else {
        return;
      };
      stream_seeded_body::<R>(writer, resp_seed, resp_len).await;
    }

    "/abort-head" => {
      // Intentionally drop responder without answering (yields 500 cleanly on both H1 and H2).
      drop(responder);
    }

    "/abort-body" => {
      let total =
        (parse_query_u64(query, "n").unwrap_or(262_144) as usize).clamp(1024, MAX_BODY_BYTES);
      let cut = (parse_query_u64(query, "cut").unwrap_or(8192) as usize).clamp(1, total - 1);
      let chunked = parse_query_u64(query, "chunked").unwrap_or(0) != 0;
      let body_len = if chunked {
        BodyLength::Unknown
      } else {
        BodyLength::Exact(total as u64)
      };
      let Ok(mut writer) = responder
        .start(Response::new(StatusCode::OK).map_body(|_| ()), body_len)
        .await
      else {
        return;
      };
      let mut stream = SeededStream::new(0xdead_beef);
      let mut rem = cut;
      while rem > 0 {
        let take = rem.min(STREAM_CHUNK_BYTES);
        let mut buf = vec![0u8; take];
        stream.fill(&mut buf);
        if writer.send(Bytes::from(buf)).await.is_err() {
          return;
        }
        rem -= take;
      }
      // Intentionally drop `writer` without calling `finish` to truncate the response mid-body.
      drop(writer);
    }

    "/upgrade" => {
      let reply = Response::new(StatusCode::SWITCHING_PROTOCOLS).map_body(|_| ());
      let Ok(mut upgraded) = responder.upgrade(reply).await else {
        return;
      };
      let mut len_buf = [0u8; 4];
      let mut buf = [0u8; 8192];
      loop {
        if stop_signal.is_triggered() {
          break;
        }
        let got = select(
          pin!(upgraded.read_exact(&mut len_buf)),
          pin!(select(
            pin!(stop_signal.wait()),
            pin!(R::sleep(Duration::from_secs(15))),
          )),
        )
        .await;
        match got {
          Either::Left((Ok(()), _)) => {}
          _ => break,
        }
        let frame_len = (u32::from_be_bytes(len_buf) as usize).min(256 * 1024);
        let mut hasher = Sha256::new();
        let mut rem = frame_len;
        let mut failed = false;
        while rem > 0 {
          let take = rem.min(buf.len());
          let read = select(
            pin!(upgraded.read_exact(&mut buf[..take])),
            pin!(R::sleep(Duration::from_secs(10))),
          )
          .await;
          match read {
            Either::Left((Ok(()), _)) => {
              hasher.update(&buf[..take]);
              rem -= take;
            }
            _ => {
              failed = true;
              break;
            }
          }
        }
        if failed {
          break;
        }
        let digest = hasher.finish_bytes();
        let write = select(
          pin!(async {
            upgraded.write_all(&digest).await?;
            upgraded.flush().await
          }),
          pin!(R::sleep(Duration::from_secs(10))),
        )
        .await;
        if !matches!(write, Either::Left((Ok(()), _))) {
          break;
        }
      }
      let _ = upgraded.close().await;
    }

    "/ws" => {
      let options = AcceptOptions::new()
        .with_supported_subprotocols(["soak.v1"])
        .with_max_message_size(MAX_BODY_BYTES);
      let mut ws = match responder.into_websocket(options).await {
        Ok(ws) => ws,
        Err(err) => {
          let answer = err.suggested_response();
          if let Some(r) = err.into_responder() {
            let _ = r.respond(answer).await;
          }
          return;
        }
      };

      loop {
        if stop_signal.is_triggered() {
          let _ = select(
            pin!(ws.close(CloseCode::GoingAway, "restart")),
            pin!(R::sleep(Duration::from_secs(2))),
          )
          .await;
          break;
        }
        let next = select(
          pin!(ws.next()),
          pin!(select(
            pin!(stop_signal.wait()),
            pin!(R::sleep(Duration::from_secs(20))),
          )),
        )
        .await;
        match next {
          Either::Left((Some(Ok(msg)), _)) => {
            let send = select(pin!(ws.send(msg)), pin!(R::sleep(Duration::from_secs(15)))).await;
            if !matches!(send, Either::Left((Ok(()), _))) {
              break;
            }
          }
          Either::Left((Some(Err(_)) | None, _)) => break,
          Either::Right((Either::Left(((), _)), _)) => {
            let _ = select(
              pin!(ws.close(CloseCode::GoingAway, "restart")),
              pin!(R::sleep(Duration::from_secs(2))),
            )
            .await;
            break;
          }
          Either::Right((Either::Right(((), _)), _)) => break,
        }
      }
    }

    _ => {
      let _ = responder
        .respond(Response::new(StatusCode::NOT_FOUND).with_body("not found"))
        .await;
    }
  }
}

async fn bind_port_preferring<R: SoakRuntime>(
  preferred: u16,
) -> Result<(<R::Net as Net>::TcpListener, u16), String> {
  if preferred != 0 {
    for _ in 0..40 {
      match <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, preferred)))
        .await
      {
        Ok(listener) => {
          let port = listener
            .local_addr()
            .map_err(|e| format!("local_addr: {e}"))?
            .port();
          return Ok((listener, port));
        }
        Err(_) => R::sleep(Duration::from_millis(50)).await,
      }
    }
  }
  let listener = <R::Net as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))
    .await
    .map_err(|e| format!("bind ephemeral: {e}"))?;
  let port = listener
    .local_addr()
    .map_err(|e| format!("local_addr: {e}"))?
    .port();
  Ok((listener, port))
}

fn make_serve_options<R: SoakRuntime>(
  tls: Option<TlsServer>,
) -> Result<ServeOptions<R::Net>, String> {
  let accept = match tls {
    Some(tls) => AcceptorOptions::new().with_tls(tls),
    None => AcceptorOptions::new(),
  };
  let limits = Limits::server().with_max_body_bytes(Some((MAX_BODY_BYTES + 1024) as u64));
  let timeouts = Timeouts::server()
    .with_request_head(Some(Duration::from_secs(15)))
    .with_body(Some(Duration::from_secs(20)))
    .with_write(Some(Duration::from_secs(20)))
    .with_idle(Some(Duration::from_secs(20)))
    .with_drain(Some(Duration::from_secs(15)));

  let server_opts = ServerOptions::<R::Net>::new(accept)
    .map_err(|e| format!("server options: {e}"))?
    .with_limits(limits)
    .with_timeouts(timeouts)
    .with_h2(H2Options::server().with_extended_connect(true))
    .map_err(|e| format!("server h2 options: {e}"))?;

  Ok(ServeOptions::new(server_opts).with_max_connections(1024))
}

/// Starts one generation of the dual-listener server (plain H1+WS + TLS H2+H1+WS) and returns
/// its bound ports, stop signal, and join handles.
async fn start_generation<R: SoakRuntime>(
  tls_server: TlsServer,
  preferred_plain: u16,
  preferred_tls: u16,
) -> Result<
  (
    u16,
    u16,
    StopSignal,
    crate::runtime::TaskHandle<usize>,
    crate::runtime::TaskHandle<usize>,
  ),
  String,
> {
  let (plain_listener, plain_port) = bind_port_preferring::<R>(preferred_plain).await?;
  let (tls_listener, tls_port) = bind_port_preferring::<R>(preferred_tls).await?;

  let plain_opts = make_serve_options::<R>(None)?;
  let tls_opts = make_serve_options::<R>(Some(tls_server))?;

  let stop = StopSignal::new();
  let stop_plain_serve = stop.clone();
  let stop_plain_handler = stop.clone();
  let plain_task = R::spawn(serve::<R::Net, _, _, _>(
    plain_listener,
    plain_opts,
    move |ex| handle_exchange::<R>(ex, stop_plain_handler.clone()),
    async move { stop_plain_serve.wait().await },
  ));

  let stop_tls_serve = stop.clone();
  let stop_tls_handler = stop.clone();
  let tls_task = R::spawn(serve::<R::Net, _, _, _>(
    tls_listener,
    tls_opts,
    move |ex| handle_exchange::<R>(ex, stop_tls_handler.clone()),
    async move { stop_tls_serve.wait().await },
  ));

  Ok((plain_port, tls_port, stop, plain_task, tls_task))
}

/// Supervises the loopback server: starts generation 1 immediately, restarts cleanly every
/// `restart_secs` (default 300s = 5 minutes), and shuts down cleanly when `shutdown` fires.
pub(crate) async fn run_server_supervisor<R: SoakRuntime>(
  tls_server: TlsServer,
  endpoints: Arc<ServerEndpoints>,
  counters: Arc<Counters>,
  restart_secs: u64,
  ready: StopSignal,
  shutdown: StopSignal,
) -> Result<(), String> {
  let (mut plain_port, mut tls_port, mut gen_stop, mut plain_task, mut tls_task) =
    start_generation::<R>(tls_server.clone(), 0, 0).await?;
  endpoints.publish(plain_port, tls_port);
  ready.trigger();

  loop {
    let wait_restart = select(
      pin!(R::sleep(Duration::from_secs(restart_secs.max(5)))),
      pin!(shutdown.wait()),
    )
    .await;

    let final_stop = matches!(wait_restart, Either::Right(_));

    endpoints.restarting.store(true, Ordering::Release);
    gen_stop.trigger();

    let plain_left = plain_task.join().await?;
    let tls_left = tls_task.join().await?;
    let total_left = (plain_left + tls_left) as u64;
    if total_left > 0 {
      counters
        .server_drain_leftovers
        .fetch_add(total_left, Ordering::Relaxed);
      eprintln!(
        "soak: server drain left {total_left} open connection(s) (plain={plain_left}, tls={tls_left})"
      );
    }

    if final_stop {
      endpoints.restarting.store(false, Ordering::Release);
      return Ok(());
    }

    let (new_plain, new_tls, new_stop, new_plain_task, new_tls_task) =
      start_generation::<R>(tls_server.clone(), plain_port, tls_port).await?;
    plain_port = new_plain;
    tls_port = new_tls;
    gen_stop = new_stop;
    plain_task = new_plain_task;
    tls_task = new_tls_task;
    endpoints.publish(plain_port, tls_port);
    counters.server_restarts.fetch_add(1, Ordering::Relaxed);

    // Keep the restart window briefly open so workers finishing in-flight retries classify cleanly.
    let _ = select(
      pin!(R::sleep(Duration::from_millis(750))),
      pin!(shutdown.wait()),
    )
    .await;
    endpoints.restarting.store(false, Ordering::Release);
  }
}
