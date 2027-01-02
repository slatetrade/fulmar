//! Concurrent seeded soak client workload exercising HTTP/1.1, HTTP/2, WebSocket, and upgrades.

use crate::{
  hash::{
    MAX_BODY_BYTES, Rng, STREAM_CHUNK_BYTES, SeededBodySource, SeededStream, Sha256,
    seeded_ascii_string, seeded_sha256_hex, sha256_bytes,
  },
  metrics::Counters,
  runtime::{SoakRuntime, StopSignal},
  server::ServerEndpoints,
};
use agnostic_net::{Net, TcpStream as _};
use fulmar_h1::{ClientConnection as H1ClientConnection, ClientOptions as H1ClientOptions};
use fulmar_h2::{ClientConnection as H2ClientConnection, Options as H2Options};
use fulmar_http::{
  Body, Bytes, ClientHandle, ConnectInfo, DialOptions, Request, StatusCode, Timeouts, TlsClient,
  Version,
};
use fulmar_net::NetStream;
use fulmar_reactor::{ClientOptions as WsClientOptions, CloseCode, Message, connect as ws_connect};
use futures_util::{
  future::{join, select},
  io::{AsyncReadExt as _, AsyncWriteExt as _},
};
use std::{
  net::{Ipv4Addr, SocketAddr},
  pin::pin,
  sync::{Arc, atomic::Ordering},
  time::Duration,
};

/// Outer safety watchdog strictly larger than per-request timeouts (`35s`), catching any hung op.
const OP_WATCHDOG: Duration = Duration::from_secs(55);

pub(crate) struct WorkerContext<R: SoakRuntime> {
  pub(crate) client: ClientHandle<R::Net>,
  pub(crate) tls_client: TlsClient,
  pub(crate) endpoints: Arc<ServerEndpoints>,
  pub(crate) counters: Arc<Counters>,
  pub(crate) stop: StopSignal,
}

impl<R: SoakRuntime> Clone for WorkerContext<R> {
  fn clone(&self) -> Self {
    Self {
      client: self.client.clone(),
      tls_client: self.tls_client.clone(),
      endpoints: Arc::clone(&self.endpoints),
      counters: Arc::clone(&self.counters),
      stop: self.stop.clone(),
    }
  }
}

fn classify_error(
  ctx: &Counters,
  endpoints: &ServerEndpoints,
  gen_before: u64,
  restarting_before: bool,
  label: &str,
  err: &str,
) {
  let gen_after = endpoints.generation();
  let restarting_after = endpoints.is_restarting();
  if restarting_before || restarting_after || gen_before != gen_after {
    ctx.restart_err.fetch_add(1, Ordering::Relaxed);
  } else {
    let n = ctx.unexpected_err.fetch_add(1, Ordering::Relaxed) + 1;
    if n <= 32 {
      eprintln!("soak: unexpected error #{n} in {label}: {err}");
    }
  }
}

fn base_url(endpoints: &ServerEndpoints, use_h2: bool) -> String {
  if use_h2 {
    format!("https://127.0.0.1:{}", endpoints.tls_port())
  } else {
    format!("http://127.0.0.1:{}", endpoints.plain_port())
  }
}

fn record_http_ok(counters: &Counters, use_h2: bool) {
  if use_h2 {
    counters.h2_ok.fetch_add(1, Ordering::Relaxed);
  } else {
    counters.h1_ok.fetch_add(1, Ordering::Relaxed);
  }
}

/// Runs one worker task loop until `ctx.stop` is triggered.
pub(crate) async fn run_worker<R: SoakRuntime>(
  worker_id: usize,
  base_seed: u64,
  ctx: WorkerContext<R>,
) {
  let worker_seed = base_seed
    ^ ((worker_id as u64)
      .wrapping_add(1)
      .wrapping_mul(0x9e37_79b9_7f4a_7c15));
  let mut rng = Rng::new(worker_seed);

  while !ctx.stop.is_triggered() {
    let op_seed = rng.next_u64();
    let pick = rng.gen_range(100);
    let ctx_clone = ctx.clone();

    let completed = match pick {
      // 0..=39: HTTP/1.1 operations
      0..=39 => {
        let sub = rng.gen_range(100);
        R::timeout(
          OP_WATCHDOG,
          run_http_op::<R>(ctx_clone, false, sub, op_seed),
        )
        .await
      }
      // 40..=79: HTTP/2 operations
      40..=79 => {
        let sub = rng.gen_range(100);
        R::timeout(OP_WATCHDOG, run_http_op::<R>(ctx_clone, true, sub, op_seed)).await
      }
      // 80..=92: WebSocket (plain H1, TLS H1, and RFC 8441 over H2)
      80..=92 => {
        let mode = rng.gen_range(3);
        R::timeout(OP_WATCHDOG, run_ws_op::<R>(ctx_clone, mode, op_seed)).await
      }
      // 93..=99: Raw protocol upgrades (HTTP/1.1 101 and HTTP/2 Extended CONNECT)
      _ => {
        let use_h2 = rng.gen_bool(1, 2);
        R::timeout(OP_WATCHDOG, run_upgrade_op::<R>(ctx_clone, use_h2, op_seed)).await
      }
    };

    if completed.is_none() {
      ctx.counters.hung_ops.fetch_add(1, Ordering::Relaxed);
      eprintln!(
        "soak: HUNG operation detected (worker={worker_id}, pick={pick}, op_seed={op_seed:#x}, watchdog={}s)",
        OP_WATCHDOG.as_secs()
      );
    }
  }
}

async fn run_http_op<R: SoakRuntime>(ctx: WorkerContext<R>, use_h2: bool, sub: u64, op_seed: u64) {
  let mut rng = Rng::new(op_seed);
  let gen_before = ctx.endpoints.generation();
  let restarting_before = ctx.endpoints.is_restarting();
  let base = base_url(&ctx.endpoints, use_h2);
  let proto = if use_h2 { "h2" } else { "h1" };

  match sub {
    // Small answers (0..=1024 bytes)
    0..=24 => {
      let body_seed = rng.next_u64();
      let len = rng.gen_range(1025) as usize;
      let url = format!("{base}/small?s={body_seed}&n={len}");
      let Ok(req) = Request::get(&url) else {
        return;
      };
      verify_download::<R>(
        &ctx,
        req,
        body_seed,
        len,
        0,
        use_h2,
        gen_before,
        restarting_before,
        &format!("{proto}/small"),
      )
      .await;
    }

    // Sized download (0..=8 MiB, exact or chunked)
    25..=44 => {
      let body_seed = rng.next_u64();
      let len = rng.pick_body_len();
      let chunked = u8::from(rng.gen_bool(1, 2));
      let url = format!("{base}/download?s={body_seed}&n={len}&chunked={chunked}");
      let Ok(req) = Request::get(&url) else {
        return;
      };
      verify_download::<R>(
        &ctx,
        req,
        body_seed,
        len,
        0,
        use_h2,
        gen_before,
        restarting_before,
        &format!("{proto}/download({len})"),
      )
      .await;
    }

    // Sized upload + bidirectional response (0..=8 MiB in both directions)
    45..=64 => {
      let up_seed = rng.next_u64();
      let up_len = rng.pick_body_len();
      let down_seed = rng.next_u64();
      let down_len = if up_len > 1024 * 1024 {
        rng.gen_range(128 * 1024) as usize
      } else {
        rng.pick_body_len()
      };
      let known_len = rng.gen_bool(1, 2);
      let chunked_resp = u8::from(rng.gen_bool(1, 2));
      let url = format!("{base}/echo?s={down_seed}&rn={down_len}&chunked={chunked_resp}");
      verify_upload_echo::<R>(
        &ctx,
        &url,
        up_seed,
        up_len,
        down_seed,
        down_len,
        known_len,
        use_h2,
        gen_before,
        restarting_before,
        &format!("{proto}/echo(up={up_len},down={down_len})"),
      )
      .await;
    }

    // Slow client reader (pauses 1..=3 seconds mid-download)
    65..=71 => {
      let body_seed = rng.next_u64();
      let len = 128 * 1024 + (rng.gen_range(1024 * 1024) as usize);
      let pause_ms = 1000 + rng.gen_range(2001);
      let url = format!("{base}/download?s={body_seed}&n={len}&chunked=1");
      let Ok(req) = Request::get(&url) else {
        return;
      };
      verify_download::<R>(
        &ctx,
        req,
        body_seed,
        len,
        pause_ms,
        use_h2,
        gen_before,
        restarting_before,
        &format!("{proto}/slow-client-read({pause_ms}ms)"),
      )
      .await;
    }

    // Slow server reader (server pauses 1..=3 seconds mid-upload)
    72..=77 => {
      let up_seed = rng.next_u64();
      let up_len = 128 * 1024 + (rng.gen_range(512 * 1024) as usize);
      let down_seed = rng.next_u64();
      let down_len = 4096;
      let pause_ms = 1000 + rng.gen_range(2001);
      let url = format!("{base}/echo?s={down_seed}&rn={down_len}&pause_ms={pause_ms}");
      verify_upload_echo::<R>(
        &ctx,
        &url,
        up_seed,
        up_len,
        down_seed,
        down_len,
        true,
        use_h2,
        gen_before,
        restarting_before,
        &format!("{proto}/slow-server-read({pause_ms}ms)"),
      )
      .await;
    }

    // Mid-flight client drop (drop response body early, drop send future, or drop BodySender)
    78..=85 => {
      let variant = rng.gen_range(3);
      match variant {
        0 => {
          // Drop response body after 1..=3 chunks of a 2 MiB download.
          let url = format!("{base}/download?s={op_seed}&n=2097152&chunked=1");
          if let Ok(req) = Request::get(&url)
            && let Ok(resp) = ctx.client.send_request(req).await
          {
            let mut body = resp.into_body();
            let chunks = 1 + (rng.gen_range(3) as usize);
            for _ in 0..chunks {
              match body.data().await {
                Some(Ok(chunk)) => {
                  ctx
                    .counters
                    .bytes_down
                    .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                }
                _ => break,
              }
            }
            drop(body);
          }
        }
        1 => {
          // Drop BodySender mid-upload without finish (channel abort).
          let url = format!("{base}/echo?s={op_seed}&rn=64");
          if let Ok(base_req) = Request::post(&url) {
            let (mut tx, body) = Body::channel(64 * 1024);
            let req = base_req.with_body(body);
            let send_fut = ctx.client.send_request(req);
            let feed_fut = async move {
              let mut stream = SeededStream::new(op_seed);
              for _ in 0..3 {
                let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
                stream.fill(&mut buf);
                if tx.send(Bytes::from(buf)).await.is_err() {
                  break;
                }
              }
              drop(tx);
            };
            let _ = join(send_fut, feed_fut).await;
          }
        }
        _ => {
          // Drop send_request future mid-upload after a short timer.
          let url = format!("{base}/echo?s={op_seed}&rn=64&pause_ms=1500");
          if let Ok(base_req) = Request::post(&url) {
            let source = SeededBodySource::new(op_seed, 1024 * 1024, false, None);
            let req = base_req.with_body(Body::from_source(Box::new(source)));
            let _ = select(
              pin!(ctx.client.send_request(req)),
              pin!(R::sleep(Duration::from_millis(25))),
            )
            .await;
          }
        }
      }
      ctx.counters.client_drop.fetch_add(1, Ordering::Relaxed);
    }

    // Mid-flight server abort (/abort-head -> 500, /abort-body -> body error)
    86..=92 => {
      if rng.gen_bool(1, 3) {
        let url = format!("{base}/abort-head");
        if let Ok(req) = Request::get(&url) {
          match ctx.client.send_request(req).await {
            Ok(resp) if resp.status() == StatusCode::INTERNAL_SERVER_ERROR => {
              let _ = resp.into_body().collect(4096).await;
              ctx.counters.server_abort.fetch_add(1, Ordering::Relaxed);
            }
            Ok(resp) => {
              classify_error(
                &ctx.counters,
                &ctx.endpoints,
                gen_before,
                restarting_before,
                &format!("{proto}/abort-head"),
                &format!("unexpected status {}", resp.status()),
              );
            }
            Err(err) => {
              classify_error(
                &ctx.counters,
                &ctx.endpoints,
                gen_before,
                restarting_before,
                &format!("{proto}/abort-head"),
                &err.to_string(),
              );
            }
          }
        }
      } else {
        let total = 262_144 + (rng.gen_range(512 * 1024) as usize);
        let cut = 1024 + (rng.gen_range(64 * 1024) as usize);
        let chunked = u8::from(rng.gen_bool(1, 2));
        let url = format!("{base}/abort-body?n={total}&cut={cut}&chunked={chunked}");
        if let Ok(req) = Request::get(&url) {
          match ctx.client.send_request(req).await {
            Ok(resp) => {
              let mut body = resp.into_body();
              let mut read = 0usize;
              let mut saw_err = false;
              while let Some(item) = body.data().await {
                match item {
                  Ok(chunk) => {
                    read += chunk.len();
                    ctx
                      .counters
                      .bytes_down
                      .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                  }
                  Err(_) => {
                    saw_err = true;
                    break;
                  }
                }
              }
              if saw_err {
                ctx.counters.server_abort.fetch_add(1, Ordering::Relaxed);
              } else {
                // Truncated response completed as Ok without error!
                ctx.counters.hash_mismatch.fetch_add(1, Ordering::Relaxed);
                eprintln!(
                  "soak: CORRUPTION {proto}/abort-body returned Ok EOF after {read}/{total} bytes (cut={cut})"
                );
              }
            }
            Err(_) => {
              ctx.counters.server_abort.fetch_add(1, Ordering::Relaxed);
            }
          }
        }
      }
    }

    // Connections closed by either side (client Connection: close or server /close-conn)
    _ => {
      let body_seed = rng.next_u64();
      let len = rng.gen_range(4096) as usize;
      if !use_h2 && rng.gen_bool(1, 2) {
        let url = format!("{base}/small?s={body_seed}&n={len}");
        let Ok(req) = Request::get(&url) else {
          return;
        };
        let Ok(req) = req.with_field("connection", "close") else {
          return;
        };
        verify_download::<R>(
          &ctx,
          req,
          body_seed,
          len,
          0,
          false,
          gen_before,
          restarting_before,
          "h1/client-close",
        )
        .await;
      } else if !use_h2 {
        let url = format!("{base}/close-conn?s={body_seed}&n={len}");
        let Ok(req) = Request::get(&url) else {
          return;
        };
        verify_download::<R>(
          &ctx,
          req,
          body_seed,
          len,
          0,
          false,
          gen_before,
          restarting_before,
          "h1/server-close",
        )
        .await;
      } else {
        // Dedicated short-lived HTTP/2 connection explicitly closed by the client.
        run_short_h2_close::<R>(&ctx, body_seed, len, gen_before, restarting_before).await;
      }
    }
  }
}

#[allow(clippy::too_many_arguments)]
async fn verify_download<R: SoakRuntime>(
  ctx: &WorkerContext<R>,
  req: Request,
  body_seed: u64,
  expected_len: usize,
  pause_ms: u64,
  use_h2: bool,
  gen_before: u64,
  restarting_before: bool,
  label: &str,
) {
  let resp = match ctx.client.send_request(req).await {
    Ok(r) => r,
    Err(err) => {
      classify_error(
        &ctx.counters,
        &ctx.endpoints,
        gen_before,
        restarting_before,
        label,
        &err.to_string(),
      );
      return;
    }
  };
  if resp.status() != StatusCode::OK {
    classify_error(
      &ctx.counters,
      &ctx.endpoints,
      gen_before,
      restarting_before,
      label,
      &format!("status {}", resp.status()),
    );
    return;
  }
  let hdr_hash = resp
    .head()
    .fields()
    .get("x-body-hash")
    .and_then(|v| std::str::from_utf8(v).ok())
    .map(str::to_owned);

  let mut body = resp.into_body();
  let mut hasher = Sha256::new();
  let mut got_len = 0usize;
  let mut paused = false;

  while let Some(item) = body.data().await {
    match item {
      Ok(chunk) => {
        hasher.update(&chunk);
        got_len += chunk.len();
        ctx
          .counters
          .bytes_down
          .fetch_add(chunk.len() as u64, Ordering::Relaxed);
        if pause_ms > 0 && !paused && got_len >= 32 * 1024 {
          paused = true;
          let _ = select(
            pin!(R::sleep(Duration::from_millis(pause_ms))),
            pin!(ctx.stop.wait()),
          )
          .await;
        }
      }
      Err(err) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          label,
          &err.to_string(),
        );
        return;
      }
    }
  }

  let got_hex = hasher.finish_hex();
  let expected_hex = seeded_sha256_hex(body_seed, expected_len);
  if got_len != expected_len
    || got_hex != expected_hex
    || hdr_hash.as_deref() != Some(expected_hex.as_str())
  {
    ctx.counters.hash_mismatch.fetch_add(1, Ordering::Relaxed);
    eprintln!(
      "soak: HASH MISMATCH in {label}: got_len={got_len} exp_len={expected_len} got={got_hex} exp={expected_hex} hdr={hdr_hash:?}"
    );
    return;
  }
  record_http_ok(&ctx.counters, use_h2);
}

#[allow(clippy::too_many_arguments)]
async fn verify_upload_echo<R: SoakRuntime>(
  ctx: &WorkerContext<R>,
  url: &str,
  up_seed: u64,
  up_len: usize,
  down_seed: u64,
  down_len: usize,
  known_len: bool,
  use_h2: bool,
  gen_before: u64,
  restarting_before: bool,
  label: &str,
) {
  let Ok(base_req) = Request::post(url) else {
    return;
  };
  let source = SeededBodySource::new(up_seed, up_len, known_len, None);
  let req = base_req.with_body(Body::from_source(Box::new(source)));

  let resp = match ctx.client.send_request(req).await {
    Ok(r) => r,
    Err(err) => {
      classify_error(
        &ctx.counters,
        &ctx.endpoints,
        gen_before,
        restarting_before,
        label,
        &err.to_string(),
      );
      return;
    }
  };
  ctx
    .counters
    .bytes_up
    .fetch_add(up_len as u64, Ordering::Relaxed);

  if resp.status() != StatusCode::OK {
    classify_error(
      &ctx.counters,
      &ctx.endpoints,
      gen_before,
      restarting_before,
      label,
      &format!("status {}", resp.status()),
    );
    return;
  }

  let got_up_hdr = resp
    .head()
    .fields()
    .get("x-upload-hash")
    .and_then(|v| std::str::from_utf8(v).ok())
    .map(str::to_owned);
  let got_down_hdr = resp
    .head()
    .fields()
    .get("x-body-hash")
    .and_then(|v| std::str::from_utf8(v).ok())
    .map(str::to_owned);

  let mut body = resp.into_body();
  let mut hasher = Sha256::new();
  let mut got_len = 0usize;
  while let Some(item) = body.data().await {
    match item {
      Ok(chunk) => {
        hasher.update(&chunk);
        got_len += chunk.len();
        ctx
          .counters
          .bytes_down
          .fetch_add(chunk.len() as u64, Ordering::Relaxed);
      }
      Err(err) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          label,
          &err.to_string(),
        );
        return;
      }
    }
  }

  let exp_up = seeded_sha256_hex(up_seed, up_len);
  let exp_down = seeded_sha256_hex(down_seed, down_len);
  let got_down = hasher.finish_hex();

  if got_up_hdr.as_deref() != Some(exp_up.as_str())
    || got_len != down_len
    || got_down != exp_down
    || got_down_hdr.as_deref() != Some(exp_down.as_str())
  {
    ctx.counters.hash_mismatch.fetch_add(1, Ordering::Relaxed);
    eprintln!(
      "soak: HASH MISMATCH in {label}: up_hdr={got_up_hdr:?} exp_up={exp_up} down_len={got_len}/{down_len} got_down={got_down} exp_down={exp_down}"
    );
    return;
  }
  record_http_ok(&ctx.counters, use_h2);
}

async fn run_short_h2_close<R: SoakRuntime>(
  ctx: &WorkerContext<R>,
  body_seed: u64,
  len: usize,
  gen_before: u64,
  restarting_before: bool,
) {
  let port = ctx.endpoints.tls_port();
  let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
  let tcp = match <R::Net as Net>::TcpStream::connect(addr).await {
    Ok(s) => s,
    Err(err) => {
      classify_error(
        &ctx.counters,
        &ctx.endpoints,
        gen_before,
        restarting_before,
        "h2/close-dial",
        &err.to_string(),
      );
      return;
    }
  };
  let plain = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
  let tls = match ctx
    .tls_client
    .connect(plain, "localhost", &[Version::H2])
    .await
  {
    Ok(s) => s,
    Err(err) => {
      classify_error(
        &ctx.counters,
        &ctx.endpoints,
        gen_before,
        restarting_before,
        "h2/close-tls",
        &err.to_string(),
      );
      return;
    }
  };
  let Ok((conn, driver)) = H2ClientConnection::new::<R::Net>(tls, &H2Options::client()) else {
    return;
  };
  let drv_task = R::spawn(driver);

  let url = format!("https://127.0.0.1:{port}/small?s={body_seed}&n={len}");
  if let Ok(req) = Request::get(&url) {
    match conn.send_request(req).await {
      Ok(resp) => {
        let mut body = resp.into_body();
        let mut hasher = Sha256::new();
        let mut got_len = 0usize;
        let mut ok = true;
        while let Some(item) = body.data().await {
          match item {
            Ok(chunk) => {
              hasher.update(&chunk);
              got_len += chunk.len();
              ctx
                .counters
                .bytes_down
                .fetch_add(chunk.len() as u64, Ordering::Relaxed);
            }
            Err(err) => {
              classify_error(
                &ctx.counters,
                &ctx.endpoints,
                gen_before,
                restarting_before,
                "h2/close-body",
                &err.to_string(),
              );
              ok = false;
              break;
            }
          }
        }
        if ok {
          let got_hex = hasher.finish_hex();
          let exp_hex = seeded_sha256_hex(body_seed, len);
          if got_len != len || got_hex != exp_hex {
            ctx.counters.hash_mismatch.fetch_add(1, Ordering::Relaxed);
            eprintln!("soak: HASH MISMATCH in h2/close: {got_hex} != {exp_hex}");
          } else {
            ctx.counters.h2_ok.fetch_add(1, Ordering::Relaxed);
          }
        }
      }
      Err(err) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          "h2/close-req",
          &err.to_string(),
        );
      }
    }
  }

  conn.shutdown();
  drop(conn);
  let _ = R::timeout(Duration::from_secs(5), drv_task.join()).await;
}

async fn run_ws_op<R: SoakRuntime>(ctx: WorkerContext<R>, mode: u64, op_seed: u64) {
  let mut rng = Rng::new(op_seed);
  let gen_before = ctx.endpoints.generation();
  let restarting_before = ctx.endpoints.is_restarting();

  match mode {
    // 0: plain ws:// over HTTP/1.1; 1: wss:// over TLS HTTP/1.1
    0 | 1 => {
      let use_tls = mode == 1;
      let url = if use_tls {
        format!("wss://127.0.0.1:{}/ws", ctx.endpoints.tls_port())
      } else {
        format!("ws://127.0.0.1:{}/ws", ctx.endpoints.plain_port())
      };
      let mut opts = WsClientOptions::new()
        .with_subprotocols(["soak.v1"])
        .with_max_message_size(MAX_BODY_BYTES);
      if use_tls {
        opts = opts.with_dial(DialOptions::new().with_tls(ctx.tls_client.clone()));
      }
      let (mut ws, _) = match ws_connect::<R::Net>(&url, opts).await {
        Ok(pair) => pair,
        Err(err) => {
          classify_error(
            &ctx.counters,
            &ctx.endpoints,
            gen_before,
            restarting_before,
            if use_tls { "wss/h1" } else { "ws/h1" },
            &err.to_string(),
          );
          return;
        }
      };

      drive_ws_session::<R, _>(
        &mut ws,
        &mut rng,
        &ctx,
        gen_before,
        restarting_before,
        if use_tls { "wss/h1" } else { "ws/h1" },
      )
      .await;
    }

    // 2: RFC 8441 WebSocket over HTTP/2
    _ => {
      let port = ctx.endpoints.tls_port();
      let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
      let tcp = match <R::Net as Net>::TcpStream::connect(addr).await {
        Ok(s) => s,
        Err(err) => {
          classify_error(
            &ctx.counters,
            &ctx.endpoints,
            gen_before,
            restarting_before,
            "ws/h2-dial",
            &err.to_string(),
          );
          return;
        }
      };
      let plain = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
      let tls = match ctx
        .tls_client
        .connect(plain, "localhost", &[Version::H2])
        .await
      {
        Ok(s) => s,
        Err(err) => {
          classify_error(
            &ctx.counters,
            &ctx.endpoints,
            gen_before,
            restarting_before,
            "ws/h2-tls",
            &err.to_string(),
          );
          return;
        }
      };
      let Ok((conn, driver)) = H2ClientConnection::new::<R::Net>(tls, &H2Options::client()) else {
        return;
      };
      let drv_task = R::spawn(driver);

      let url = format!("wss://127.0.0.1:{port}/ws");
      let opts = WsClientOptions::new()
        .with_subprotocols(["soak.v1"])
        .with_max_message_size(MAX_BODY_BYTES);
      match conn
        .connect_websocket::<<R::Net as Net>::Runtime>(&url, opts)
        .await
      {
        Ok((mut ws, _head)) => {
          drive_ws_session::<R, _>(
            &mut ws,
            &mut rng,
            &ctx,
            gen_before,
            restarting_before,
            "ws/h2",
          )
          .await;
          drop(ws);
        }
        Err(err) => {
          classify_error(
            &ctx.counters,
            &ctx.endpoints,
            gen_before,
            restarting_before,
            "ws/h2-connect",
            &err.to_string(),
          );
        }
      }
      conn.shutdown();
      drop(conn);
      let _ = R::timeout(Duration::from_secs(5), drv_task.join()).await;
    }
  }
}

async fn drive_ws_session<R: SoakRuntime, S: fulmar_reactor::Duplex>(
  ws: &mut fulmar_reactor::WebSocket<<R::Net as Net>::Runtime, fulmar_reactor::ClientRole, S>,
  rng: &mut Rng,
  ctx: &WorkerContext<R>,
  gen_before: u64,
  restarting_before: bool,
  label: &str,
) {
  let msg_count = 2 + (rng.gen_range(5) as usize);
  let abrupt_drop = rng.gen_bool(1, 5);

  for i in 0..msg_count {
    let msg_seed = rng.next_u64();
    let len = match rng.gen_range(10) {
      0 => 0,
      1..=5 => 1 + (rng.gen_range(2048) as usize),
      6..=8 => 2049 + (rng.gen_range(65_536) as usize),
      _ => 65_537 + (rng.gen_range(512 * 1024) as usize),
    };
    let is_text = rng.gen_bool(1, 2);

    let exp_digest = if is_text {
      let text = seeded_ascii_string(msg_seed, len);
      let digest = sha256_bytes(text.as_bytes());
      if let Err(err) = ws.send_text(&text).await {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          label,
          &err.to_string(),
        );
        return;
      }
      ctx
        .counters
        .bytes_up
        .fetch_add(text.len() as u64, Ordering::Relaxed);
      digest
    } else {
      let mut data = vec![0u8; len];
      SeededStream::new(msg_seed).fill(&mut data);
      let digest = sha256_bytes(&data);
      if let Err(err) = ws.send_binary(&data).await {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          label,
          &err.to_string(),
        );
        return;
      }
      ctx
        .counters
        .bytes_up
        .fetch_add(data.len() as u64, Ordering::Relaxed);
      digest
    };

    if abrupt_drop && i + 1 == msg_count {
      // Intentionally drop WebSocket mid-flight without close handshake.
      ctx.counters.client_drop.fetch_add(1, Ordering::Relaxed);
      return;
    }

    if i == 1 && rng.gen_bool(1, 4) {
      let _ = select(
        pin!(R::sleep(Duration::from_millis(500 + rng.gen_range(1000)))),
        pin!(ctx.stop.wait()),
      )
      .await;
    }

    match ws.next().await {
      Some(Ok(Message::Text(t))) if is_text => {
        ctx
          .counters
          .bytes_down
          .fetch_add(t.as_str().len() as u64, Ordering::Relaxed);
        if sha256_bytes(t.as_str().as_bytes()) != exp_digest {
          ctx.counters.hash_mismatch.fetch_add(1, Ordering::Relaxed);
          eprintln!("soak: HASH MISMATCH in {label} text frame");
          return;
        }
      }
      Some(Ok(Message::Binary(b))) if !is_text => {
        ctx
          .counters
          .bytes_down
          .fetch_add(b.len() as u64, Ordering::Relaxed);
        if sha256_bytes(b.as_ref()) != exp_digest {
          ctx.counters.hash_mismatch.fetch_add(1, Ordering::Relaxed);
          eprintln!("soak: HASH MISMATCH in {label} binary frame");
          return;
        }
      }
      Some(Ok(_)) => {
        ctx.counters.hash_mismatch.fetch_add(1, Ordering::Relaxed);
        eprintln!("soak: MESSAGE KIND MISMATCH in {label}");
        return;
      }
      Some(Err(err)) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          label,
          &err.to_string(),
        );
        return;
      }
      None => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          label,
          "unexpected EOF before echo",
        );
        return;
      }
    }
  }

  let _ = select(
    pin!(ws.close(CloseCode::Normal, "done")),
    pin!(R::sleep(Duration::from_secs(3))),
  )
  .await;
  ctx.counters.ws_ok.fetch_add(1, Ordering::Relaxed);
}

async fn run_upgrade_op<R: SoakRuntime>(ctx: WorkerContext<R>, use_h2: bool, op_seed: u64) {
  let mut rng = Rng::new(op_seed);
  let gen_before = ctx.endpoints.generation();
  let restarting_before = ctx.endpoints.is_restarting();

  if !use_h2 {
    let port = ctx.endpoints.plain_port();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let tcp = match <R::Net as Net>::TcpStream::connect(addr).await {
      Ok(s) => s,
      Err(err) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          "upgrade/h1-dial",
          &err.to_string(),
        );
        return;
      }
    };
    let stream = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let opts = H1ClientOptions::new()
      .with_timeouts(Timeouts::client().with_total(Some(Duration::from_secs(15))));
    let conn = H1ClientConnection::<R::Net>::new(stream, &opts);
    let Ok(req) = Request::get(&format!("http://127.0.0.1:{port}/upgrade")) else {
      return;
    };
    let Ok(req) = req.with_upgrade("soak-echo") else {
      return;
    };
    match conn.upgrade(req).await {
      Ok(fulmar_h1::Switch::Switched(_, mut upgraded)) => {
        if drive_upgrade_frames(
          &mut upgraded,
          &mut rng,
          &ctx,
          gen_before,
          restarting_before,
          "upgrade/h1",
        )
        .await
        {
          ctx.counters.upgrade_h1_ok.fetch_add(1, Ordering::Relaxed);
        }
      }
      Ok(fulmar_h1::Switch::Refused(resp)) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          "upgrade/h1",
          &format!("refused with {}", resp.status()),
        );
      }
      Err(err) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          "upgrade/h1",
          &err.to_string(),
        );
      }
    }
  } else {
    let port = ctx.endpoints.tls_port();
    let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let tcp = match <R::Net as Net>::TcpStream::connect(addr).await {
      Ok(s) => s,
      Err(err) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          "upgrade/h2-dial",
          &err.to_string(),
        );
        return;
      }
    };
    let plain = NetStream::plain(tcp, ConnectInfo::new(Some(addr)));
    let tls = match ctx
      .tls_client
      .connect(plain, "localhost", &[Version::H2])
      .await
    {
      Ok(s) => s,
      Err(err) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          "upgrade/h2-tls",
          &err.to_string(),
        );
        return;
      }
    };
    let Ok((conn, driver)) = H2ClientConnection::new::<R::Net>(tls, &H2Options::client()) else {
      return;
    };
    let drv_task = R::spawn(driver);
    let Ok(req) = Request::get(&format!("https://127.0.0.1:{port}/upgrade")) else {
      conn.shutdown();
      drop(conn);
      let _ = R::timeout(Duration::from_secs(5), drv_task.join()).await;
      return;
    };
    let Ok(req) = req.with_upgrade("soak-echo") else {
      conn.shutdown();
      drop(conn);
      let _ = R::timeout(Duration::from_secs(5), drv_task.join()).await;
      return;
    };
    match conn.open_tunnel(req).await {
      Ok(fulmar_h2::Switch::Switched(_, mut tun)) => {
        if drive_upgrade_frames(
          &mut tun,
          &mut rng,
          &ctx,
          gen_before,
          restarting_before,
          "upgrade/h2",
        )
        .await
        {
          ctx.counters.upgrade_h2_ok.fetch_add(1, Ordering::Relaxed);
        }
        drop(tun);
      }
      Ok(fulmar_h2::Switch::Refused(resp)) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          "upgrade/h2",
          &format!("refused with {}", resp.status()),
        );
      }
      Err(err) => {
        classify_error(
          &ctx.counters,
          &ctx.endpoints,
          gen_before,
          restarting_before,
          "upgrade/h2",
          &err.to_string(),
        );
      }
    }
    conn.shutdown();
    drop(conn);
    let _ = R::timeout(Duration::from_secs(5), drv_task.join()).await;
  }
}

async fn drive_upgrade_frames<S>(
  io: &mut S,
  rng: &mut Rng,
  ctx: &WorkerContext<impl SoakRuntime>,
  gen_before: u64,
  restarting_before: bool,
  label: &str,
) -> bool
where
  S: futures_util::AsyncRead + futures_util::AsyncWrite + Unpin,
{
  let rounds = 1 + (rng.gen_range(4) as usize);
  let abrupt = rng.gen_bool(1, 6);

  for r in 0..rounds {
    let seed = rng.next_u64();
    let len = rng.gen_range(32 * 1024) as usize;
    let mut payload = vec![0u8; len];
    SeededStream::new(seed).fill(&mut payload);
    let expected = sha256_bytes(&payload);

    let len_hdr = (len as u32).to_be_bytes();
    if let Err(err) = io.write_all(&len_hdr).await {
      classify_error(
        &ctx.counters,
        &ctx.endpoints,
        gen_before,
        restarting_before,
        label,
        &err.to_string(),
      );
      return false;
    }
    if let Err(err) = io.write_all(&payload).await {
      classify_error(
        &ctx.counters,
        &ctx.endpoints,
        gen_before,
        restarting_before,
        label,
        &err.to_string(),
      );
      return false;
    }
    if let Err(err) = io.flush().await {
      classify_error(
        &ctx.counters,
        &ctx.endpoints,
        gen_before,
        restarting_before,
        label,
        &err.to_string(),
      );
      return false;
    }
    ctx
      .counters
      .bytes_up
      .fetch_add((4 + len) as u64, Ordering::Relaxed);

    if abrupt && r + 1 == rounds {
      ctx.counters.client_drop.fetch_add(1, Ordering::Relaxed);
      return false;
    }

    let mut got = [0u8; 32];
    if let Err(err) = io.read_exact(&mut got).await {
      classify_error(
        &ctx.counters,
        &ctx.endpoints,
        gen_before,
        restarting_before,
        label,
        &err.to_string(),
      );
      return false;
    }
    ctx.counters.bytes_down.fetch_add(32, Ordering::Relaxed);
    if got != expected {
      ctx.counters.hash_mismatch.fetch_add(1, Ordering::Relaxed);
      eprintln!("soak: HASH MISMATCH in {label}");
      return false;
    }
  }
  let _ = io.close().await;
  true
}
