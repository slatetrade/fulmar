//! Accept loop, connection lifecycle management, and graceful drain for [`serve`].

use super::{
  Exchange, ServeOptions, ServerConnection, ServerOptions,
  signal::{Phase, ServeDropGuard, ServeState, WaitSignal},
};
use agnostic_lite::RuntimeLite;
use agnostic_net::Net;
#[cfg(all(test, feature = "tokio"))]
use fulmar_net::NetStream;
#[cfg(feature = "h2")]
use fulmar_proto::Version;
use futures_util::{
  FutureExt as _,
  future::{Either, select},
};
use std::{
  future::Future,
  io,
  net::SocketAddr,
  panic::AssertUnwindSafe,
  pin::{Pin, pin},
  sync::Arc,
  time::Duration,
};
#[cfg(feature = "h2")]
use std::{
  future::poll_fn,
  sync::{Mutex, PoisonError},
  task::{Poll, Waker},
};

/// Backoff after a non-transient `accept` error (such as running out of file descriptors).
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

/// Accepted transport handed from an [`AcceptSource`] to its connection task.
pub(crate) enum Incoming<N: Net> {
  Tcp(N::TcpStream),
  #[cfg(all(test, feature = "tokio"))]
  Boxed(NetStream<N::TcpStream>),
}

/// Private seam for the accepting step of [`serve`], allowing tests to drive deterministic accept
/// errors, arbitrary peer addresses, and simulated streams.
pub(crate) trait AcceptSource<N: Net>: Send {
  fn accept_next(&mut self) -> impl Future<Output = io::Result<(Incoming<N>, SocketAddr)>> + Send;
}

struct TcpListenerSource<L>(L);

impl<N: Net> AcceptSource<N> for TcpListenerSource<N::TcpListener> {
  async fn accept_next(&mut self) -> io::Result<(Incoming<N>, SocketAddr)> {
    let (tcp, addr) = <N::TcpListener as agnostic_net::TcpListener>::accept(&self.0).await?;
    Ok((Incoming::Tcp(tcp), addr))
  }
}

/// Accepts connections on `listener` until `stop` resolves, then lets every active connection
/// finish within `options.server().timeouts().drain()`.
///
/// Returns how many connections were still open when `drain` expired: `0` means every in-flight
/// request received its answer cleanly.
///
/// **Dropped before its end:** the listener closes immediately, and every active connection and
/// handler is cut and dropped as at the end of `drain`.
///
/// **Upgraded connections:** if a handler hands an [`Upgraded`](crate::Upgraded) stream or
/// `WebSocket` to a task of its own and returns, this connection's slot is freed and
/// `max_connections`, `drain`, and dropping `serve` no longer govern that socket.
///
/// ```rust,no_run
/// # #[cfg(feature = "tokio")]
/// # async fn example(
/// #   listener: agnostic_net::tokio::TcpListener,
/// #   options: fulmar_http::tokio::ServeOptions,
/// #   stop: std::future::Pending<()>,
/// # ) -> usize {
/// #   async fn route(_req: fulmar_http::Request) -> fulmar_http::Response {
/// #     fulmar_http::Response::new(fulmar_http::StatusCode::OK)
/// #   }
/// fulmar_http::serve::<agnostic_net::tokio::Net, _, _, _>(
///   listener,
///   options,
///   |exchange| async move {
///     let (request, responder) = exchange.into_parts();
///     let _ = responder.respond(route(request).await).await;
///   },
///   stop,
/// )
/// .await
/// # }
/// # fn main() {
/// #   #[cfg(feature = "tokio")]
/// #   let _ = example;
/// # }
/// ```
pub async fn serve<N, H, F, S>(
  listener: N::TcpListener,
  options: ServeOptions<N>,
  handler: H,
  stop: S,
) -> usize
where
  N: Net,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
  S: Future<Output = ()> + Send,
{
  serve_with::<N, _, H, F, S>(TcpListenerSource(listener), options, handler, stop).await
}

pub(crate) async fn serve_with<N, A, H, F, S>(
  listener: A,
  options: ServeOptions<N>,
  handler: H,
  stop: S,
) -> usize
where
  N: Net,
  A: AcceptSource<N>,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
  S: Future<Output = ()> + Send,
{
  let drain_timeout = options.server().timeouts().drain();
  let server_options = options.server().clone();
  let state = ServeState::new(options.max_connections(), options.max_per_address());
  let _drop_guard = ServeDropGuard::new(Arc::clone(&state));

  let mut stop = pin!(stop);
  let mut listener = Some(listener);

  loop {
    let has_slot = {
      let slot_fut = pin!(state.wait_for_slot());
      match select(stop.as_mut(), slot_fut).await {
        Either::Left(((), _)) => false,
        Either::Right((ok, _)) => ok,
      }
    };
    if !has_slot {
      break;
    }

    let Some(source) = listener.as_mut() else {
      break;
    };
    let accepted = {
      let accept_fut = pin!(source.accept_next());
      match select(stop.as_mut(), accept_fut).await {
        Either::Left(((), _)) => break,
        Either::Right((res, _)) => res,
      }
    };

    match accepted {
      Ok((incoming, peer_addr)) => {
        let Some(guard) = state.try_acquire(peer_addr.ip()) else {
          drop(incoming);
          continue;
        };

        let server_options = server_options.clone();
        let handler = handler.clone();
        let task_state = Arc::clone(&state);
        N::Runtime::spawn_detach(async move {
          // `_guard` is declared first so it drops last — only after the handler and connection
          // (and its socket) have been dropped, even if the handler panics.
          let _guard = guard;
          let res = AssertUnwindSafe(run_connection::<N, H, F>(
            incoming,
            server_options,
            handler,
            task_state,
          ))
          .catch_unwind()
          .await;
          if res.is_err() {
            fulmar_trace::warn!("server connection task panicked");
          }
        });
      }
      Err(err) => {
        if is_transient_accept_error(&err) {
          continue;
        }
        fulmar_trace::warn!(
          error = %err,
          kind = ?err.kind(),
          "accept failed; waiting 1s before retrying"
        );
        let should_continue = {
          let sleep_fut = pin!(sleep_for::<N::Runtime>(ACCEPT_ERROR_BACKOFF));
          match select(stop.as_mut(), sleep_fut).await {
            Either::Left(((), _)) => false,
            Either::Right(((), _)) => true,
          }
        };
        if !should_continue {
          break;
        }
      }
    }
  }

  // Stop accepting immediately by dropping the listener before notifying active connections.
  drop(listener);
  state.set_phase(Phase::Stopping);

  if state.active_count() == 0 {
    return 0;
  }

  match drain_timeout {
    Some(limit) => {
      let drained = {
        let empty_fut = pin!(state.wait_empty());
        let deadline_fut = pin!(sleep_for::<N::Runtime>(limit));
        match select(empty_fut, deadline_fut).await {
          Either::Left(((), _)) => true,
          Either::Right(((), _)) => false,
        }
      };
      if drained {
        0
      } else {
        let still_open = state.begin_over();
        state.wait_empty().await;
        still_open
      }
    }
    None => {
      state.wait_empty().await;
      0
    }
  }
}

async fn run_connection<N, H, F>(
  incoming: Incoming<N>,
  server_options: ServerOptions<N>,
  handler: H,
  state: Arc<ServeState>,
) where
  N: Net,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
{
  if state.phase() >= Phase::Stopping {
    return;
  }

  let mut wait_sig = pin!(state.wait_for(Phase::Stopping));

  let connection = {
    let accept_fut = pin!(accept_incoming::<N>(incoming, &server_options));
    match select(accept_fut, wait_sig.as_mut()).await {
      Either::Left((Ok(conn), _)) => conn,
      Either::Left((Err(err), _)) => {
        fulmar_trace::debug!(error = %err, "server connection accept failed");
        return;
      }
      Either::Right((_, _)) => return,
    }
  };

  #[cfg(feature = "h2")]
  if connection.version() == Version::H2 {
    run_h2_connection(connection, handler, &state, wait_sig).await;
    return;
  }

  run_h1_connection(connection, handler, &state, wait_sig).await;
}

async fn run_h1_connection<N, H, F>(
  mut connection: ServerConnection<N>,
  handler: H,
  state: &ServeState,
  mut wait_sig: Pin<&mut WaitSignal<'_>>,
) where
  N: Net,
  H: Fn(Exchange<N>) -> F,
  F: Future<Output = ()>,
{
  let mut shut_down = false;

  loop {
    let phase = state.phase();
    if phase == Phase::Over {
      return;
    }
    if phase == Phase::Stopping && !shut_down {
      connection.shutdown();
      shut_down = true;
      wait_sig.as_mut().get_mut().advance_to(Phase::Over);
    }

    let next = if !shut_down {
      let outcome = {
        let req_fut = pin!(connection.next_request());
        match select(req_fut, wait_sig.as_mut()).await {
          Either::Left((res, _)) => Some(res),
          Either::Right((sig, _)) => {
            if sig == Phase::Over {
              return;
            }
            None
          }
        }
      };
      match outcome {
        Some(res) => res,
        None => {
          connection.shutdown();
          shut_down = true;
          wait_sig.as_mut().get_mut().advance_to(Phase::Over);
          continue;
        }
      }
    } else {
      let req_fut = pin!(connection.next_request());
      match select(req_fut, wait_sig.as_mut()).await {
        Either::Left((res, _)) => res,
        Either::Right((_, _)) => return,
      }
    };

    let exchange = match next {
      Ok(Some(exchange)) => exchange,
      Ok(None) => break,
      Err(err) => {
        fulmar_trace::debug!(error = %err, "server connection ended");
        break;
      }
    };

    // Keep the handler future outside `drive_with` so that when `stop` interrupts `drive_with`
    // only the borrow of `connection` is dropped, `shutdown()` runs immediately, and `work`
    // resumes under a second `drive_with` until completion or `Phase::Over`.
    let mut work = pin!(handler(exchange));
    if !shut_down {
      let interrupted = {
        let drive_fut = pin!(connection.drive_with(work.as_mut()));
        match select(drive_fut, wait_sig.as_mut()).await {
          Either::Left(((), _)) => None,
          Either::Right((sig, _)) => Some(sig),
        }
      };
      if let Some(sig) = interrupted {
        if sig == Phase::Over {
          return;
        }
        connection.shutdown();
        shut_down = true;
        wait_sig.as_mut().get_mut().advance_to(Phase::Over);
        let drive_fut = pin!(connection.drive_with(work));
        if matches!(select(drive_fut, wait_sig.as_mut()).await, Either::Right(_)) {
          return;
        }
      }
    } else {
      let drive_fut = pin!(connection.drive_with(work));
      if matches!(select(drive_fut, wait_sig.as_mut()).await, Either::Right(_)) {
        return;
      }
    }
  }
}

/// Active spawned-handler counter for one HTTP/2 connection so the connection holds its place in
/// [`ServeState`] until both its socket and its last handler have ended.
#[cfg(feature = "h2")]
struct ConnHandlers {
  inner: Mutex<(usize, Option<Waker>)>,
}

#[cfg(feature = "h2")]
impl ConnHandlers {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      inner: Mutex::new((0, None)),
    })
  }

  fn acquire(self: &Arc<Self>) -> HandlerGuard {
    let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
    guard.0 = guard.0.saturating_add(1);
    HandlerGuard {
      handlers: Arc::clone(self),
    }
  }

  async fn wait_zero(&self) {
    struct ClearWaker<'a>(&'a ConnHandlers);
    impl Drop for ClearWaker<'_> {
      fn drop(&mut self) {
        let mut guard = self.0.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.1 = None;
      }
    }

    let _clear = ClearWaker(self);
    poll_fn(|cx| {
      let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
      if guard.0 == 0 {
        guard.1 = None;
        return Poll::Ready(());
      }
      guard.1 = Some(cx.waker().clone());
      Poll::Pending
    })
    .await;
  }
}

#[cfg(feature = "h2")]
struct HandlerGuard {
  handlers: Arc<ConnHandlers>,
}

#[cfg(feature = "h2")]
impl Drop for HandlerGuard {
  fn drop(&mut self) {
    let waker = {
      let mut guard = self
        .handlers
        .inner
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
      guard.0 = guard.0.saturating_sub(1);
      if guard.0 == 0 { guard.1.take() } else { None }
    };
    if let Some(waker) = waker {
      waker.wake();
    }
  }
}

#[cfg(feature = "h2")]
async fn run_h2_connection<N, H, F>(
  mut connection: ServerConnection<N>,
  handler: H,
  state: &Arc<ServeState>,
  mut wait_sig: Pin<&mut WaitSignal<'_>>,
) where
  N: Net,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
{
  let handlers = ConnHandlers::new();
  let mut shut_down = false;

  loop {
    let phase = state.phase();
    if phase == Phase::Over {
      break;
    }
    if phase == Phase::Stopping && !shut_down {
      connection.shutdown();
      shut_down = true;
      wait_sig.as_mut().get_mut().advance_to(Phase::Over);
    }

    let next = if !shut_down {
      let outcome = {
        let req_fut = pin!(connection.next_request());
        match select(req_fut, wait_sig.as_mut()).await {
          Either::Left((res, _)) => Some(res),
          Either::Right((sig, _)) => {
            if sig == Phase::Over {
              break;
            }
            None
          }
        }
      };
      match outcome {
        Some(res) => res,
        None => {
          connection.shutdown();
          shut_down = true;
          wait_sig.as_mut().get_mut().advance_to(Phase::Over);
          continue;
        }
      }
    } else {
      let req_fut = pin!(connection.next_request());
      match select(req_fut, wait_sig.as_mut()).await {
        Either::Left((res, _)) => res,
        Either::Right((_, _)) => break,
      }
    };

    let exchange = match next {
      Ok(Some(exchange)) => exchange,
      Ok(None) => break,
      Err(err) => {
        fulmar_trace::debug!(error = %err, "server connection ended");
        break;
      }
    };

    // Acquire before spawning so `wait_zero` accounts for every handler even if the connection ends
    // before the spawned task gets its first poll.
    let handler_guard = handlers.acquire();
    let task_state = Arc::clone(state);
    let handler = handler.clone();
    N::Runtime::spawn_detach(async move {
      // `_handler_guard` is declared first so it drops last — only after the handler future and
      // its `Exchange`/`Responder` have dropped, even on panic or `Phase::Over`.
      let _handler_guard = handler_guard;
      if task_state.phase() == Phase::Over {
        drop(exchange);
        return;
      }
      let work = pin!(AssertUnwindSafe(async move { handler(exchange).await }).catch_unwind());
      let over = pin!(task_state.wait_for(Phase::Over));
      match select(work, over).await {
        Either::Left((Err(_), _)) => {
          fulmar_trace::warn!("server HTTP/2 handler panicked");
        }
        Either::Left((Ok(()), _)) | Either::Right(_) => {}
      }
    });
  }

  // Close the socket before waiting for every handler future to end or be dropped on `Phase::Over`.
  drop(connection);
  handlers.wait_zero().await;
}

async fn accept_incoming<N: Net>(
  incoming: Incoming<N>,
  options: &ServerOptions<N>,
) -> Result<ServerConnection<N>, fulmar_proto::Error> {
  match incoming {
    Incoming::Tcp(tcp) => ServerConnection::accept(tcp, options).await,
    #[cfg(all(test, feature = "tokio"))]
    Incoming::Boxed(stream) => options.accept_boxed(stream).await,
  }
}

fn is_transient_accept_error(err: &io::Error) -> bool {
  matches!(
    err.kind(),
    io::ErrorKind::ConnectionReset
      | io::ErrorKind::ConnectionAborted
      | io::ErrorKind::ConnectionRefused
  )
}

async fn sleep_for<R: RuntimeLite>(duration: Duration) {
  if duration.is_zero() {
    return;
  }
  let _ = R::sleep(duration).await;
}
