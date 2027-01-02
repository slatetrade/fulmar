//! WebSocket interoperability server built on [`fulmar_http::serve`] and
//! [`fulmar_http::Responder::into_websocket`].
//!
//! Usage: `ws-interop-server <port>`
//!
//! HTTP routes:
//! - `GET /health`           -> `200 OK` (`ok\n`)
//! - `GET /last-close/<tag>` -> waits up to 2 s and returns `<code> <clean|unclean>\n`
//! - `GET /last-limit/<tag>` -> waits up to 2 s and returns the recorded limit error
//!
//! WebSocket routes:
//! - `/echo` or `/echo/<tag>`: 4 MiB cap, permessage-deflate enabled; supports text/binary echo
//!   plus control messages `"cmd:server-ping"`, `"cmd:check-pong"`, and `"cmd:close:<code>:<reason>"`.
//! - `/no-deflate` or `/no-deflate/<tag>`: 4 MiB cap, no compression.
//! - `/limit/<tag>`: 64 KiB cap; records protocol/assemble refusal under `<tag>`.
#![forbid(unsafe_code)]

#[cfg(not(all(feature = "tokio", feature = "websocket")))]
fn main() {}

#[cfg(all(feature = "tokio", feature = "websocket"))]
#[tokio::main]
async fn main() {
  app::run().await;
}

#[cfg(all(feature = "tokio", feature = "websocket"))]
mod app {
  use agnostic_net::{Net, TcpListener as _};
  use fulmar_http::{
    AcceptOptions, AcceptorOptions, Response, StatusCode, serve,
    tokio::{Exchange, ServeOptions, ServerOptions},
  };
  use fulmar_reactor::{CloseCode, Error as WsError, Message};
  use std::{
    collections::HashMap,
    env,
    net::{Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
  };
  use websocket_proto::{
    connection::EncodeError,
    negotiation::{ServerDeflateConfig, accept_deflate_offer},
  };

  type TokioNet = agnostic_net::tokio::Net;

  const MAX_MESSAGE: usize = 4 * 1024 * 1024;
  const LIMIT_MESSAGE: usize = 64 * 1024;

  #[derive(Default)]
  struct SharedState {
    last_close: Mutex<HashMap<String, (u16, bool)>>,
    last_limit: Mutex<HashMap<String, String>>,
  }

  fn path_only(raw: &str) -> &str {
    raw.split('?').next().unwrap_or(raw)
  }

  async fn wait_map_value<T: Clone>(map: &Mutex<HashMap<String, T>>, tag: &str) -> Option<T> {
    for _ in 0..100 {
      if let Some(val) = map.lock().expect("state lock").get(tag).cloned() {
        return Some(val);
      }
      tokio::time::sleep(Duration::from_millis(20)).await;
    }
    None
  }

  async fn handle_exchange(exchange: Exchange, state: Arc<SharedState>) {
    let (request, responder) = exchange.into_parts();
    let path = path_only(request.head().path()).to_owned();

    if path == "/health" {
      let _ = responder
        .respond(Response::new(StatusCode::OK).with_body("ok\n"))
        .await;
      return;
    }

    if let Some(tag) = path.strip_prefix("/last-close/") {
      match wait_map_value(&state.last_close, tag).await {
        Some((code, clean)) => {
          let label = if clean { "clean" } else { "unclean" };
          let _ = responder
            .respond(Response::new(StatusCode::OK).with_body(format!("{code} {label}\n")))
            .await;
        }
        None => {
          let _ = responder
            .respond(Response::new(StatusCode::NOT_FOUND).with_body("missing\n"))
            .await;
        }
      }
      return;
    }

    if let Some(tag) = path.strip_prefix("/last-limit/") {
      match wait_map_value(&state.last_limit, tag).await {
        Some(outcome) => {
          let _ = responder
            .respond(Response::new(StatusCode::OK).with_body(format!("{outcome}\n")))
            .await;
        }
        None => {
          let _ = responder
            .respond(Response::new(StatusCode::NOT_FOUND).with_body("missing\n"))
            .await;
        }
      }
      return;
    }

    let (route, tag): (&str, Option<String>) = if path == "/echo" {
      ("echo", None)
    } else if let Some(t) = path.strip_prefix("/echo/") {
      ("echo", Some(t.to_owned()))
    } else if path == "/no-deflate" {
      ("no-deflate", None)
    } else if let Some(t) = path.strip_prefix("/no-deflate/") {
      ("no-deflate", Some(t.to_owned()))
    } else if let Some(t) = path.strip_prefix("/limit/") {
      ("limit", Some(t.to_owned()))
    } else if path == "/limit" {
      ("limit", None)
    } else {
      let _ = responder
        .respond(Response::new(StatusCode::NOT_FOUND).with_body("not found\n"))
        .await;
      return;
    };

    if let Some(t) = &tag {
      if route == "limit" {
        state.last_limit.lock().expect("limit lock").remove(t);
      } else {
        state.last_close.lock().expect("close lock").remove(t);
      }
    }

    let (options, use_deflate) = match route {
      "echo" => {
        let deflate_config = ServerDeflateConfig::new();
        let negotiated = accept_deflate_offer(
          request.head().fields().get_all("sec-websocket-extensions"),
          &deflate_config,
        )
        .is_some();
        (
          AcceptOptions::new()
            .with_max_message_size(MAX_MESSAGE)
            .with_deflate(deflate_config),
          negotiated,
        )
      }
      "no-deflate" => (
        AcceptOptions::new().with_max_message_size(MAX_MESSAGE),
        false,
      ),
      "limit" => (
        AcceptOptions::new().with_max_message_size(LIMIT_MESSAGE),
        false,
      ),
      _ => return,
    };

    let mut ws = match responder.into_websocket(options).await {
      Ok(ws) => ws,
      Err(err) => {
        let answer = err.suggested_response();
        if let Some(responder) = err.into_responder() {
          let _ = responder.respond(answer).await;
        }
        return;
      }
    };

    if route == "limit" {
      while let Some(res) = ws.next().await {
        match res {
          Ok(msg) => {
            if ws.send(msg).await.is_err() {
              break;
            }
          }
          Err(err) => {
            let outcome = match err {
              WsError::Protocol(code) => format!("protocol:{}", code.as_u16()),
              WsError::Assemble(_) => "assemble".to_owned(),
              other => format!("other:{other}"),
            };
            if let Some(t) = tag {
              state
                .last_limit
                .lock()
                .expect("limit lock")
                .insert(t, outcome);
            }
            return;
          }
        }
      }
      return;
    }

    while let Some(res) = ws.next().await {
      let message = match res {
        Ok(msg) => msg,
        Err(_) => break,
      };

      if let Message::Text(ref text) = message {
        let s = text.as_str();
        if s == "cmd:server-ping" {
          if ws.ping(b"srv-ping").await.is_err() {
            break;
          }
          continue;
        }
        if s == "cmd:check-pong" {
          let reply = if ws.last_pong().is_some() {
            "pong-ok"
          } else {
            "pong-missing"
          };
          if ws.send_text(reply).await.is_err() {
            break;
          }
          continue;
        }
        if let Some(rest) = s.strip_prefix("cmd:close:") {
          let mut parts = rest.splitn(2, ':');
          let code: u16 = parts.next().and_then(|c| c.parse().ok()).unwrap_or(1000);
          let reason = parts.next().unwrap_or("");
          let _ = ws.close(CloseCode::from_u16(code), reason).await;
          break;
        }
      }

      let message = match message {
        Message::Text(text) if text.len() > 1 => {
          let mut chars = text.as_str().chars();
          chars.next();
          Message::text(chars.as_str())
        }
        other => other,
      };
      if use_deflate {
        let compressed = match &message {
          Message::Text(text) => ws.send_text_compressed(text).await,
          Message::Binary(data) => ws.send_binary_compressed(data).await,
        };
        match compressed {
          Ok(()) => continue,
          Err(WsError::Encode(EncodeError::CompressionUnavailable)) => {}
          Err(_) => break,
        }
      }
      if ws.send(message).await.is_err() {
        break;
      }
    }

    if let (Some(t), Some(closed)) = (tag, ws.closed()) {
      state
        .last_close
        .lock()
        .expect("close lock")
        .insert(t, (closed.code().as_u16(), closed.clean()));
    }
  }

  pub(super) async fn run() {
    let port: u16 = env::args()
      .nth(1)
      .expect("usage: ws-interop-server <port>")
      .parse()
      .expect("valid TCP port");

    let server_options = ServerOptions::new(AcceptorOptions::new()).expect("default ServerOptions");
    #[cfg(feature = "h2")]
    let server_options = server_options.with_h2_prior_knowledge(false);

    let listener =
      <TokioNet as Net>::TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .expect("bind ws-interop-server listener");
    let bound = listener.local_addr().expect("local addr");
    eprintln!("ws-interop-server listening on ws://{bound}");

    let state = Arc::new(SharedState::default());
    let serve_options = ServeOptions::new(server_options);
    let _ = serve::<TokioNet, _, _, _>(
      listener,
      serve_options,
      move |exchange| handle_exchange(exchange, Arc::clone(&state)),
      async {
        let _ = tokio::signal::ctrl_c().await;
      },
    )
    .await;
  }
}
