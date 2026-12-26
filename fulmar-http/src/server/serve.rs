//! Accept loop, connection lifecycle management, and graceful drain for [`serve`].

use super::{
  Exchange, ServeOptions, ServerConnection, ServerOptions,
  signal::{ConnectionGuard, Phase, ServeDropGuard, ServeState, WaitSignal},
};
use agnostic_lite::RuntimeLite;
use agnostic_net::Net;
#[cfg(all(test, feature = "tokio"))]
use fulmar_net::NetStream;
use futures_util::future::{Either, select};
use std::{
  future::{Future, poll_fn},
  io,
  net::SocketAddr,
  panic::{AssertUnwindSafe, catch_unwind},
  pin::{Pin, pin},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::Duration,
};

/// Backoff after a non-transient `accept` error (such as running out of file descriptors).
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

/// Maximum consecutive immediately-ready accept iterations before yielding back to the executor so
/// admitted connections and `stop` cannot be starved on a single-worker runtime.
const MAX_ACCEPT_READY_STREAK: usize = 32;

/// Maximum synchronous self-waking polls when probing a newly accepted connection for an already
/// buffered request after `stop`.
const MAX_STOPPING_PROBE_POLLS: usize = 8;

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
/// Returns how many connections were still open when `drain` expired: `0` means no connections
/// remained open when `drain` ended (every non-panicking in-flight connection finished cleanly
/// before the deadline).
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
  let mut ready_streak: usize = 0;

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
    let (accepted, was_immediate) = {
      let mut accept_fut = pin!(source.accept_next());
      let mut polled_pending = false;
      let outcome = poll_fn(|cx| {
        if stop.as_mut().poll(cx).is_ready() {
          return Poll::Ready(None);
        }
        match accept_fut.as_mut().poll(cx) {
          Poll::Ready(res) => Poll::Ready(Some(res)),
          Poll::Pending => {
            polled_pending = true;
            Poll::Pending
          }
        }
      })
      .await;
      match outcome {
        Some(res) => (res, !polled_pending),
        None => break,
      }
    };

    if was_immediate {
      ready_streak = ready_streak.saturating_add(1);
    } else {
      ready_streak = 0;
    }

    match accepted {
      Ok((incoming, peer_addr)) => {
        let Some(guard) = state.try_acquire(peer_addr.ip()) else {
          drop(incoming);
          if ready_streak >= MAX_ACCEPT_READY_STREAK {
            ready_streak = 0;
            if matches!(
              select(stop.as_mut(), YieldOnce { yielded: false }).await,
              Either::Left(_)
            ) {
              break;
            }
          }
          continue;
        };

        let Ok(handler) = catch_unwind(AssertUnwindSafe(|| handler.clone())) else {
          fulmar_trace::warn!("server handler clone panicked; dropping connection");
          drop(incoming);
          drop(guard);
          if ready_streak >= MAX_ACCEPT_READY_STREAK {
            ready_streak = 0;
            if matches!(
              select(stop.as_mut(), YieldOnce { yielded: false }).await,
              Either::Left(_)
            ) {
              break;
            }
          }
          continue;
        };
        let server_options = server_options.clone();
        let task_state = Arc::clone(&state);
        N::Runtime::spawn_detach(ConnectionTask::new(
          run_connection::<N, H, F>(incoming, server_options, handler, task_state),
          guard,
        ));
        if ready_streak >= MAX_ACCEPT_READY_STREAK {
          ready_streak = 0;
          if matches!(
            select(stop.as_mut(), YieldOnce { yielded: false }).await,
            Either::Left(_)
          ) {
            break;
          }
        }
      }
      Err(err) => {
        if is_transient_accept_error(&err) {
          if ready_streak >= MAX_ACCEPT_READY_STREAK {
            ready_streak = 0;
            if matches!(
              select(stop.as_mut(), YieldOnce { yielded: false }).await,
              Either::Left(_)
            ) {
              break;
            }
          }
          continue;
        }
        ready_streak = 0;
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

/// Wrapper future for each spawned connection task.
///
/// Field declaration order is significant: `fut` (holding the incoming stream, `ServerConnection`,
/// and any in-flight handler) is declared before `_guard`, so Rust drops `fut` before `_guard`
/// even if the executor drops the task before its first poll.
pub(crate) struct ConnectionTask<F> {
  fut: Pin<Box<F>>,
  _guard: ConnectionGuard,
}

impl<F: Future<Output = ()>> ConnectionTask<F> {
  pub(crate) fn new(fut: F, guard: ConnectionGuard) -> Self {
    Self {
      fut: Box::pin(fut),
      _guard: guard,
    }
  }
}

impl<F: Future<Output = ()>> Future for ConnectionTask<F> {
  type Output = ();

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    match catch_unwind(AssertUnwindSafe(|| self.fut.as_mut().poll(cx))) {
      Ok(poll) => poll,
      Err(_) => {
        fulmar_trace::warn!("server connection task panicked");
        Poll::Ready(())
      }
    }
  }
}

/// Cooperative yield future: wakes itself once and returns `Poll::Pending`, then `Poll::Ready`.
struct YieldOnce {
  yielded: bool,
}

impl Future for YieldOnce {
  type Output = ();

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    if self.yielded {
      Poll::Ready(())
    } else {
      self.yielded = true;
      cx.waker().wake_by_ref();
      Poll::Pending
    }
  }
}

/// Waker recording whether a synchronous poll woke itself before returning `Poll::Pending`.
struct FlagWaker(AtomicBool);

impl FlagWaker {
  fn new() -> Arc<Self> {
    Arc::new(Self(AtomicBool::new(false)))
  }

  fn take(&self) -> bool {
    self.0.swap(false, Ordering::AcqRel)
  }
}

impl Wake for FlagWaker {
  fn wake(self: Arc<Self>) {
    self.0.store(true, Ordering::Release);
  }

  fn wake_by_ref(self: &Arc<Self>) {
    self.0.store(true, Ordering::Release);
  }
}

/// Polls `wait_sig` FIRST so that once the target phase (`Phase::Stopping` or `Phase::Over`) is
/// reached, `fut` is never polled again on that wakeup.
async fn race_signal<F: Future>(
  fut: Pin<&mut F>,
  mut wait_sig: Pin<&mut WaitSignal<'_>>,
) -> Either<F::Output, Phase> {
  let mut fut = fut;
  poll_fn(|cx| {
    if let Poll::Ready(phase) = wait_sig.as_mut().poll(cx) {
      return Poll::Ready(Either::Right(phase));
    }
    if let Poll::Ready(out) = fut.as_mut().poll(cx) {
      return Poll::Ready(Either::Left(out));
    }
    Poll::Pending
  })
  .await
}

pub(crate) async fn run_connection<N, H, F>(
  incoming: Incoming<N>,
  server_options: ServerOptions<N>,
  handler: H,
  state: Arc<ServeState>,
) where
  N: Net,
  H: Fn(Exchange<N>) -> F,
  F: Future<Output = ()>,
{
  if state.phase() == Phase::Over {
    return;
  }

  let mut wait_sig = pin!(state.wait_for(Phase::Stopping));
  let mut shut_down = false;

  // Accept the incoming stream (applying TCP options and any TLS handshake). Even if `stop` fired
  // between `serve` admitting this socket and the task's first poll, finish accepting (bounded by
  // `Phase::Over` / `drain`) so a request already buffered on a newly accepted connection is
  // served cleanly rather than silently dropped; an idle connection with no buffered bytes closes
  // immediately once `shutdown()` runs.
  let mut connection = {
    let accept_fut = pin!(accept_incoming::<N>(incoming, &server_options));
    if state.phase() >= Phase::Stopping {
      wait_sig.as_mut().get_mut().advance_to(Phase::Over);
    }
    match race_signal(accept_fut, wait_sig.as_mut()).await {
      Either::Left(Ok(conn)) => conn,
      Either::Left(Err(err)) => {
        fulmar_trace::debug!(error = %err, "server connection accept failed");
        return;
      }
      Either::Right(_) => return,
    }
  };

  // If `stop` was already active when this newly accepted connection became ready, probe
  // `next_request()` without blocking before calling `shutdown()`: if a request (or partial
  // request head) is already buffered on the socket, `next_request()` consumes it (moving the
  // engine out of `Idle` into `Open` or `Head`) so `shutdown()` lets that first request complete
  // with `Connection: close`, whereas a silent newly accepted socket stays `Idle` and closes
  // immediately upon `shutdown()`. Repeat while the transport synchronously self-wakes (up to
  // `MAX_STOPPING_PROBE_POLLS`) so a transport that wakes once before delivering buffered bytes is
  // not mistaken for an idle socket.
  let mut initial_exchange = None;
  if state.phase() == Phase::Stopping {
    let outcome = {
      let mut req_fut = pin!(connection.next_request());
      let flag = FlagWaker::new();
      let probe_waker = Waker::from(Arc::clone(&flag));
      let mut probe_cx = Context::from_waker(&probe_waker);
      let mut probed = None;
      for _ in 0..MAX_STOPPING_PROBE_POLLS {
        if state.phase() == Phase::Over {
          break;
        }
        flag.take();
        match req_fut.as_mut().poll(&mut probe_cx) {
          Poll::Ready(res) => {
            probed = Some(res);
            break;
          }
          Poll::Pending => {
            if !flag.take() {
              break;
            }
          }
        }
      }
      probed
    };
    match outcome {
      Some(Ok(Some(exchange))) => {
        initial_exchange = Some(exchange);
      }
      Some(Ok(None)) => return,
      Some(Err(err)) => {
        fulmar_trace::debug!(error = %err, "server connection ended");
        return;
      }
      None => {}
    }
    if state.phase() == Phase::Over {
      return;
    }
    connection.shutdown();
    shut_down = true;
    wait_sig.as_mut().get_mut().advance_to(Phase::Over);
  }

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

    let exchange = if let Some(exchange) = initial_exchange.take() {
      exchange
    } else {
      let next = if !shut_down {
        let outcome = {
          let req_fut = pin!(connection.next_request());
          match race_signal(req_fut, wait_sig.as_mut()).await {
            Either::Left(res) => Some(res),
            Either::Right(sig) => {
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
        match race_signal(req_fut, wait_sig.as_mut()).await {
          Either::Left(res) => res,
          Either::Right(_) => return,
        }
      };

      match next {
        Ok(Some(exchange)) => exchange,
        Ok(None) => break,
        Err(err) => {
          fulmar_trace::debug!(error = %err, "server connection ended");
          break;
        }
      }
    };

    // Recheck `Phase::Over` immediately before invoking `handler(exchange)` in case another task
    // published `Over` while `next_request()` was completing synchronously.
    if state.phase() == Phase::Over {
      return;
    }

    // Keep the handler future outside `drive_with` so that when `stop` interrupts `drive_with`
    // only the borrow of `connection` is dropped, `shutdown()` runs immediately, and `work`
    // resumes under a second `drive_with` until completion or `Phase::Over`.
    let mut work = pin!(handler(exchange));
    if !shut_down {
      let interrupted = {
        let drive_fut = pin!(connection.drive_with(work.as_mut()));
        match race_signal(drive_fut, wait_sig.as_mut()).await {
          Either::Left(()) => None,
          Either::Right(sig) => Some(sig),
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
        if matches!(
          race_signal(drive_fut, wait_sig.as_mut()).await,
          Either::Right(_)
        ) {
          return;
        }
      }
    } else {
      let drive_fut = pin!(connection.drive_with(work));
      if matches!(
        race_signal(drive_fut, wait_sig.as_mut()).await,
        Either::Right(_)
      ) {
        return;
      }
    }
  }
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
