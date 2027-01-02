//! Accept loop, connection lifecycle management, and graceful drain for [`serve`].

use super::{
  Exchange, ServeOptions, ServerConnection, ServerOptions,
  signal::{Phase, ServeDropGuard, ServeState, TaskGuard, WaitSignal},
};
use agnostic_lite::RuntimeLite;
use agnostic_net::Net;
use fulmar_net::LazyTimer;
#[cfg(all(test, feature = "tokio"))]
use fulmar_net::NetStream;
#[cfg(feature = "h2")]
use fulmar_proto::Version;
use futures_util::future::{Either, join, select};
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
use std::net::{IpAddr, Ipv4Addr};
#[cfg(feature = "h2")]
use std::sync::{Mutex, PoisonError, atomic::AtomicUsize};
use std::{
  future::{Future, poll_fn, ready},
  io,
  net::SocketAddr,
  panic::{AssertUnwindSafe, catch_unwind},
  pin::{Pin, pin},
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context, Poll, Wake, Waker},
  time::{Duration, Instant},
};

/// Backoff after a non-transient `accept` error (such as running out of file descriptors).
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_secs(1);

/// Maximum consecutive immediately-ready accept iterations before yielding back to the executor so
/// admitted connections and `stop` cannot be starved on a single-worker runtime.
const MAX_ACCEPT_READY_STREAK: usize = 32;

/// Maximum synchronous self-waking polls when probing accept or the first request after `stop`.
const MAX_STOPPING_PROBE_POLLS: usize = 8;

/// Maximum immediately completed HTTP/2 handlers before moving the connection.
#[cfg(feature = "h2")]
const H2_READY_LIMIT: usize = 32;

/// Requests in a row that nobody had to wait for, behind which a connection gives its thread back.
///
/// Without it a client that always has its next request ready keeps the thread for itself: a socket
/// of smol asks the system first, and never waits of its own accord.
const MAX_READY_REQUESTS: usize = 128;

/// Fallback wait after `drain` expiry before giving up on unpolled external drivers.
const UNPOLLED_GRACE: Duration = Duration::from_millis(500);

#[cfg(all(test, feature = "h2"))]
thread_local! {
  static H2_BEFORE_SPAWN: std::cell::RefCell<Option<Box<dyn FnOnce()>>> = const {
    std::cell::RefCell::new(None)
  };
  static H2_FORCED_TURNS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
  static H2_SEAT_DROPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(all(test, feature = "tokio"))]
pub(crate) type BoxedStreamFuture<N> =
  Pin<Box<dyn Future<Output = NetStream<<N as Net>::TcpStream>> + Send>>;

/// Accepted transport handed from an [`AcceptSource`] to its connection task.
pub(crate) enum Incoming<N: Net> {
  Tcp(N::TcpStream),
  #[cfg(all(test, feature = "tokio"))]
  Boxed(NetStream<N::TcpStream>),
  #[cfg(all(test, feature = "tokio"))]
  PendingBoxed(BoxedStreamFuture<N>),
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
/// On both HTTP/1.1 and HTTP/2, a handler that computes for a long time before its first `.await`
/// holds up its connection. A handler that computes without an `.await` holds the end up, also
/// behind `drain`.
///
/// **Upgraded connections:**
/// - **HTTP/1.1:** if a handler hands an [`Upgraded`](crate::Upgraded) stream or `WebSocket` to a
///   task of its own and returns, this connection's slot is freed and `max_connections`, `drain`,
///   and dropping `serve` no longer govern that socket.
/// - **HTTP/2 and HTTP/3:** a tunnel is a stream of its connection; the connection's place stays
///   taken while the tunnel is open, `stop` waits `drain` for it and then ends it, and dropping
///   `serve` ends it too.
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

/// [`serve`] over TCP and over HTTP/3 at once: one handler, one `stop`, one count and one drain
/// for both.
///
/// Whoever has made `endpoint` runs its drivers until this returns. Its options hold for HTTP/3:
/// limits, timeouts, TLS. Of `options` HTTP/3 knows the two limits on connections and `drain`.
/// **No client finds HTTP/3 without [`ServerOptions::with_alt_svc`].**
///
/// If nobody runs the drivers of `endpoint`, shutdown waits until `drain` expires (and does not
/// return when `drain` is `None`). A handler that computes without an `.await` holds the end up,
/// also behind `drain`. Dropping this future drops `endpoint`, which stops it.
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
)]
pub fn serve_with_http3<N, H, F, S>(
  listener: N::TcpListener,
  endpoint: fulmar_h3::ServerEndpoint,
  options: ServeOptions<N>,
  handler: H,
  stop: S,
) -> impl Future<Output = usize>
where
  N: Net,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
  S: Future<Output = ()> + Send,
{
  serve_with_endpoint_inner::<N, _, H, F, S>(
    TcpListenerSource(listener),
    Some(endpoint),
    options,
    handler,
    stop,
  )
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
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  {
    serve_with_endpoint_inner::<N, A, H, F, S>(listener, None, options, handler, stop).await
  }
  #[cfg(not(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
  {
    serve_with_endpoint_inner::<N, A, H, F, S>(listener, options, handler, stop).await
  }
}

async fn run_tcp_accept_loop<N, A, H, F, S>(
  listener: A,
  server_options: ServerOptions<N>,
  handler: H,
  state: Arc<ServeState>,
  stop: S,
) -> Instant
where
  N: Net,
  A: AcceptSource<N>,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
  S: Future<Output = ()> + Send,
{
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
        let guard = {
          let place_fut = pin!(state.place_for(peer_addr.ip()));
          match select(stop.as_mut(), place_fut).await {
            Either::Left(((), _)) => {
              drop(incoming);
              break;
            }
            Either::Right((Some(guard), _)) => guard,
            Either::Right((None, _)) => {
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
            }
          }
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
        let task_guard = state.start_task();
        N::Runtime::spawn_detach(ConnectionTask::new(
          run_connection::<N, H, F>(incoming, server_options, handler, task_state),
          guard,
          task_guard,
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
  let stopped_at = LazyTimer::<N::Runtime>::now();
  state.set_phase(Phase::Stopping);
  stopped_at
}

#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
async fn accept_h3_until_stopping<N, H, F>(
  mut endpoint: fulmar_h3::ServerEndpoint,
  handler: H,
  state: Arc<ServeState>,
  own_gate: bool,
) -> fulmar_h3::ServerEndpoint
where
  N: Net,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
{
  let mut wait_sig = pin!(state.wait_for(Phase::Stopping));
  let mut ready_streak: usize = 0;

  loop {
    if state.phase() >= Phase::Stopping {
      return endpoint;
    }

    let outcome = {
      let mut accept_fut = pin!(endpoint.accept());
      let mut polled_pending = false;
      let res = poll_fn(|cx| {
        if let Some(phase) = wait_sig.check_ready() {
          return Poll::Ready(Either::Right(phase));
        }
        match accept_fut.as_mut().poll(cx) {
          Poll::Ready(opt) => return Poll::Ready(Either::Left(opt)),
          Poll::Pending => polled_pending = true,
        }
        if let Poll::Ready(phase) = wait_sig.as_mut().poll(cx) {
          return Poll::Ready(Either::Right(phase));
        }
        Poll::Pending
      })
      .await;
      match res {
        Either::Left(opt) => Either::Left((opt, !polled_pending)),
        Either::Right(_) => Either::Right(()),
      }
    };
    let (accepted, was_immediate) = match outcome {
      Either::Left(pair) => pair,
      Either::Right(()) => return endpoint,
    };

    ready_streak = if was_immediate {
      ready_streak.saturating_add(1)
    } else {
      0
    };

    let Some(conn) = accepted else {
      fulmar_trace::warn!("HTTP/3 server endpoint ended before stop");
      wait_sig.as_mut().await;
      return endpoint;
    };

    match catch_unwind(AssertUnwindSafe(|| handler.clone())) {
      Ok(handler) => {
        // Connections admitted by our pre-handshake gate already share a place with the engine.
        // Connections accepted before our gate (or under a foreign gate) acquire our place here
        // and hand a share back to the engine via `__hold` so it stays held until retirement.
        let place: Option<Arc<dyn fulmar_h3::Place>> = if own_gate { conn.__place() } else { None };
        let place = match place {
          Some(place) => Some(place),
          None => {
            let peer_ip = conn
              .info()
              .peer()
              .map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |addr| addr.ip());
            state.try_acquire_h3(peer_ip).map(|guard| {
              let place: Arc<dyn fulmar_h3::Place> = Arc::new(guard);
              conn.__hold(Arc::clone(&place));
              place
            })
          }
        };
        if let Some(place) = place {
          let task_state = Arc::clone(&state);
          let task_guard = state.start_task();
          N::Runtime::spawn_detach(ConnectionTask::new(
            Box::pin(run_shared_phase(
              ServerConnection::from(conn),
              handler,
              task_state,
            )),
            place,
            task_guard,
          ));
        } else {
          drop(conn);
        }
      }
      Err(_) => {
        fulmar_trace::warn!("server handler clone panicked; dropping connection");
        drop(conn);
      }
    }

    if ready_streak >= MAX_ACCEPT_READY_STREAK {
      ready_streak = 0;
      let yield_fut = pin!(YieldOnce { yielded: false });
      if matches!(
        race_signal(yield_fut, wait_sig.as_mut()).await,
        Either::Right(_)
      ) {
        return endpoint;
      }
    }
  }
}

#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
async fn shutdown_h3_endpoint(
  mut endpoint: fulmar_h3::ServerEndpoint,
  drain: Option<Duration>,
) -> usize {
  let handle = endpoint.handle();
  let shutdown = pin!(handle.shutdown(drain));
  let drain_accepts = pin!(async move {
    let mut count: usize = 0;
    while let Some(conn) = endpoint.accept().await {
      drop(conn);
      count = count.saturating_add(1);
      if count >= MAX_ACCEPT_READY_STREAK {
        count = 0;
        YieldOnce { yielded: false }.await;
      }
    }
  });
  match select(shutdown, drain_accepts).await {
    Either::Left((left, _)) => left,
    Either::Right(((), shutdown)) => shutdown.await,
  }
}

/// Waits until every connection has ended, for `limit` from `stopped_at` at most, and then cuts
/// off what is left. Gives the number of connections that were still open at that moment.
///
/// `gently` is the end of the HTTP/3 endpoint as it comes by itself, and `at_once` the order to end
/// now. Both are ready at once where there is none.
async fn drain<N: Net>(
  state: &ServeState,
  stopped_at: Instant,
  limit: Option<Duration>,
  gently: impl Future<Output = ()>,
  at_once: impl Future<Output = ()>,
) -> usize {
  let mut ended = pin!(join(state.wait_ended(), gently));
  match limit {
    None => {
      ended.await;
      return 0;
    }
    Some(limit) if !limit.is_zero() => {
      if let Some(deadline) = stopped_at.checked_add(limit) {
        let timer = pin!(sleep_until::<N::Runtime>(deadline));
        if let Either::Left(_) = select(ended.as_mut(), timer).await {
          return 0;
        }
      } else {
        ended.await;
        return 0;
      }
    }
    // Nobody is waited for, so nobody is asked to come to an end by itself.
    Some(_) => {}
  }

  let still_open = state.begin_over();
  // A task of ours ends when the poll that it is in returns, however long that takes. What is left
  // of HTTP/3 ends only if somebody still polls its drivers, and that is not in our hands.
  let rest = async {
    let all = pin!(join(at_once, ended));
    let _ = select(all, pin!(sleep_for::<N::Runtime>(UNPOLLED_GRACE))).await;
  };
  join(state.wait_tasks(), rest).await;
  still_open
}

#[cfg(all(
  test,
  feature = "tokio",
  feature = "h3",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]
pub(crate) fn serve_with_endpoint<N, A, H, F, S>(
  listener: A,
  endpoint: Option<fulmar_h3::ServerEndpoint>,
  options: ServeOptions<N>,
  handler: H,
  stop: S,
) -> impl Future<Output = usize>
where
  N: Net,
  A: AcceptSource<N>,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
  S: Future<Output = ()> + Send,
{
  serve_with_endpoint_inner::<N, A, H, F, S>(listener, endpoint, options, handler, stop)
}

fn serve_with_endpoint_inner<N, A, H, F, S>(
  listener: A,
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  endpoint: Option<fulmar_h3::ServerEndpoint>,
  options: ServeOptions<N>,
  handler: H,
  stop: S,
) -> impl Future<Output = usize>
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
  let drop_guard = ServeDropGuard::new(
    Arc::clone(&state),
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    endpoint.as_ref().map(fulmar_h3::ServerEndpoint::handle),
  );

  async move {
    let _drop_guard = drop_guard;

    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    let (stopped_at, h3_endpoint) = match endpoint {
      Some(endpoint) => {
        let gate_state = Arc::clone(&state);
        let own_gate = endpoint.__count_with(Arc::new(move |proven| gate_state.h3_gate(proven)));
        if !own_gate {
          fulmar_trace::warn!(
            "HTTP/3 endpoint already has a counting gate; counting connections on accept"
          );
        }
        let (stopped_at, endpoint) = join(
          run_tcp_accept_loop(
            listener,
            server_options,
            handler.clone(),
            Arc::clone(&state),
            stop,
          ),
          accept_h3_until_stopping::<N, H, F>(endpoint, handler, Arc::clone(&state), own_gate),
        )
        .await;
        (stopped_at, Some(endpoint))
      }
      None => {
        let stopped_at =
          run_tcp_accept_loop(listener, server_options, handler, Arc::clone(&state), stop).await;
        (stopped_at, None)
      }
    };
    #[cfg(not(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
    let stopped_at =
      run_tcp_accept_loop(listener, server_options, handler, Arc::clone(&state), stop).await;

    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    if let Some(endpoint) = h3_endpoint {
      let h3_handle = endpoint.handle();
      let gently = async {
        let _ = shutdown_h3_endpoint(endpoint, None).await;
      };
      let at_once = async {
        let _ = h3_handle.shutdown(Some(Duration::ZERO)).await;
      };
      return drain::<N>(&state, stopped_at, drain_timeout, gently, at_once).await;
    }

    drain::<N>(&state, stopped_at, drain_timeout, ready(()), ready(())).await
  }
}

/// Wrapper future for each spawned connection task.
///
/// Field declaration order is significant: `fut` (holding the incoming stream, `ServerConnection`,
/// and any in-flight handler) drops first, then `_place`, then `_task`, even if the executor drops
/// the task before its first poll.
pub(crate) struct ConnectionTask<F, P> {
  fut: F,
  _place: P,
  _task: TaskGuard,
}

impl<F: Future<Output = ()> + Unpin, P> ConnectionTask<F, P> {
  pub(crate) fn new(fut: F, place: P, task: TaskGuard) -> Self {
    Self {
      fut,
      _place: place,
      _task: task,
    }
  }
}

impl<F: Future<Output = ()> + Unpin, P: Unpin> Future for ConnectionTask<F, P> {
  type Output = ();

  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    let this = self.get_mut();
    match catch_unwind(AssertUnwindSafe(|| Pin::new(&mut this.fut).poll(cx))) {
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

/// Polls `fut` without blocking during [`Phase::Stopping`], repeating only while it synchronously
/// wakes itself (up to [`MAX_STOPPING_PROBE_POLLS`]).
///
/// Returns `None` if [`Phase::Over`] is reached before completion, if `fut` returns external
/// `Poll::Pending` (waiting on network I/O or a timer), or if the self-wake cap is exhausted.
fn probe_stopping<F: Future>(mut fut: Pin<&mut F>, state: &ServeState) -> Option<F::Output> {
  let flag = FlagWaker::new();
  let probe_waker = Waker::from(Arc::clone(&flag));
  let mut probe_cx = Context::from_waker(&probe_waker);
  for _ in 0..MAX_STOPPING_PROBE_POLLS {
    if state.phase() == Phase::Over {
      return None;
    }
    flag.take();
    match fut.as_mut().poll(&mut probe_cx) {
      Poll::Ready(out) => {
        if state.phase() == Phase::Over {
          return None;
        }
        return Some(out);
      }
      Poll::Pending => {
        if !flag.take() {
          return None;
        }
      }
    }
  }
  None
}

#[cfg(feature = "h2")]
enum StoppedAction {
  ShutdownAndContinue,
  Over,
}

// Private stack-temporary poll results; boxing `Exchange` would add an
// allocation on every plain HTTP/1.1 request.
#[allow(clippy::large_enum_variant)]
enum H1Next<N: Net> {
  Ready(Result<Option<fulmar_h1::Exchange<N>>, fulmar_proto::Error>),
  Signal(Phase),
}

#[allow(clippy::large_enum_variant)]
enum H1LoopStep<N: Net> {
  Exchange(fulmar_h1::Exchange<N>, bool),
  End,
  ShutdownAndContinue,
  Over,
}

/// Checks the signal's atomic phase first so once the target phase (`Phase::Stopping` or
/// `Phase::Over`) is reached, `fut` is never polled again; polls `fut` before registering the
/// signal under the lock so an immediately-ready future takes zero locks on poll and drop.
async fn race_signal<F: Future>(
  mut fut: Pin<&mut F>,
  mut wait_sig: Pin<&mut WaitSignal<'_>>,
) -> Either<F::Output, Phase> {
  poll_fn(|cx| {
    if let Some(phase) = wait_sig.check_ready() {
      return Poll::Ready(Either::Right(phase));
    }
    if let Poll::Ready(out) = fut.as_mut().poll(cx) {
      return Poll::Ready(Either::Left(out));
    }
    if let Poll::Ready(phase) = wait_sig.as_mut().poll(cx) {
      return Poll::Ready(Either::Right(phase));
    }
    Poll::Pending
  })
  .await
}

type BoxedPhase = Pin<Box<dyn Future<Output = ()> + Send>>;
type BoxedAccept = Pin<Box<dyn Future<Output = Option<BoxedPhase>> + Send>>;

/// Stages a connection across separate boxed phases so accepting (with [`ServerOptions`]) and
/// unused protocol branches are dropped as soon as the connection moves on.
enum ConnectionPhase {
  Accepting(BoxedAccept),
  Running(BoxedPhase),
  Done,
}

impl Future for ConnectionPhase {
  type Output = ();

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    loop {
      match &mut *self {
        Self::Accepting(fut) => match fut.as_mut().poll(cx) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(Some(next)) => *self = Self::Running(next),
          Poll::Ready(None) => {
            *self = Self::Done;
            return Poll::Ready(());
          }
        },
        Self::Running(fut) => match fut.as_mut().poll(cx) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(()) => {
            *self = Self::Done;
            return Poll::Ready(());
          }
        },
        Self::Done => return Poll::Ready(()),
      }
    }
  }
}

pub(crate) fn run_connection<N, H, F>(
  incoming: Incoming<N>,
  server_options: ServerOptions<N>,
  handler: H,
  state: Arc<ServeState>,
) -> impl Future<Output = ()> + Send + Unpin + 'static
where
  N: Net,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
{
  if state.phase() == Phase::Over {
    return ConnectionPhase::Done;
  }
  ConnectionPhase::Accepting(Box::pin(accept_phase(
    incoming,
    server_options,
    handler,
    state,
  )))
}

async fn accept_phase<N, H, F>(
  incoming: Incoming<N>,
  server_options: ServerOptions<N>,
  handler: H,
  state: Arc<ServeState>,
) -> Option<BoxedPhase>
where
  N: Net,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
{
  if state.phase() == Phase::Over {
    return None;
  }

  // Accept the incoming stream (applying TCP options, any TLS handshake, and any plain HTTP/2
  // preface sniff). Always race against `Phase::Stopping`; whenever `Stopping` wins (whether
  // before or during `accept_incoming`), probe the same pinned future without blocking so
  // buffered plaintext connections resolve immediately and enter the first-request probe, whereas
  // a silent socket or incomplete TLS handshake closes at 0 ms.
  let connection = {
    let mut wait_sig = pin!(state.wait_for(Phase::Stopping));
    let mut accept_fut = pin!(accept_incoming::<N>(incoming, &server_options));
    let outcome = match race_signal(accept_fut.as_mut(), wait_sig.as_mut()).await {
      Either::Left(res) => Some(res),
      Either::Right(Phase::Stopping) => probe_stopping(accept_fut.as_mut(), &state),
      Either::Right(Phase::Over | Phase::Running) => None,
    };
    match outcome {
      Some(Ok(conn)) => conn,
      Some(Err(err)) => {
        fulmar_trace::debug!(error = %err, "server connection accept failed");
        return None;
      }
      None => return None,
    }
  };
  drop(server_options);
  if state.phase() == Phase::Over {
    return None;
  }

  #[cfg(feature = "h2")]
  if connection.version() == Version::H2 {
    return Some(Box::pin(run_shared_phase(connection, handler, state)));
  }

  Some(Box::pin(run_h1_phase(connection, handler, state)))
}

async fn run_h1_phase<N, H, F>(connection: ServerConnection<N>, handler: H, state: Arc<ServeState>)
where
  N: Net,
  H: Fn(Exchange<N>) -> F,
  F: Future<Output = ()>,
{
  if state.phase() == Phase::Over {
    return;
  }
  let wait_sig = pin!(state.wait_for(Phase::Stopping));
  run_h1_connection(connection, handler, &state, wait_sig).await;
}

#[cfg(feature = "h2")]
async fn run_shared_phase<N, H, F>(
  connection: ServerConnection<N>,
  handler: H,
  state: Arc<ServeState>,
) where
  N: Net,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
{
  if state.phase() == Phase::Over {
    return;
  }
  let wait_sig = pin!(state.wait_for(Phase::Stopping));
  run_shared_connection(connection, handler, &state, wait_sig).await;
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
  let Some((h1_conn, alt_svc)) = connection.h1_parts_mut() else {
    return;
  };
  let alt_svc = alt_svc.clone();
  let mut shut_down = false;
  let mut served_any = false;
  let mut ready_requests: usize = 0;

  loop {
    let phase = state.phase();
    if phase == Phase::Over {
      return;
    }
    if phase == Phase::Stopping && !shut_down && served_any {
      h1_conn.shutdown();
      shut_down = true;
      wait_sig.as_mut().get_mut().advance_to(Phase::Over);
    }
    if ready_requests >= MAX_READY_REQUESTS {
      ready_requests = 0;
      YieldOnce { yielded: false }.await;
      continue;
    }

    // Before the first request has been served, if `Phase::Stopping` wins the race (either already
    // active on entry or published while waiting for the first request), probe the same pinned
    // `next_request()` future without blocking before calling `shutdown()`. A buffered or
    // synchronously self-waking request completes (or advances into partial-head state) and is
    // answered with `Connection: close`, while a silent socket stays `Idle` and closes at 0 ms.
    let step = if !shut_down {
      let mut req_fut = pin!(h1_conn.next_request());
      match poll_fn(|cx| {
        if let Some(phase) = wait_sig.check_ready() {
          return Poll::Ready(H1Next::Signal(phase));
        }
        if let Poll::Ready(res) = req_fut.as_mut().poll(cx) {
          return Poll::Ready(H1Next::Ready(res));
        }
        ready_requests = 0;
        if let Poll::Ready(phase) = wait_sig.as_mut().poll(cx) {
          return Poll::Ready(H1Next::Signal(phase));
        }
        Poll::Pending
      })
      .await
      {
        H1Next::Ready(Ok(Some(exchange))) => H1LoopStep::Exchange(exchange, false),
        H1Next::Ready(Ok(None)) => H1LoopStep::End,
        H1Next::Ready(Err(err)) => {
          fulmar_trace::debug!(error = %err, "server connection ended");
          H1LoopStep::End
        }
        H1Next::Signal(Phase::Stopping) if !served_any => {
          match probe_stopping(req_fut.as_mut(), state) {
            Some(Ok(Some(exchange))) => H1LoopStep::Exchange(exchange, true),
            Some(Ok(None)) => H1LoopStep::End,
            Some(Err(err)) => {
              fulmar_trace::debug!(error = %err, "server connection ended");
              H1LoopStep::End
            }
            None if state.phase() == Phase::Over => H1LoopStep::Over,
            None => H1LoopStep::ShutdownAndContinue,
          }
        }
        H1Next::Signal(Phase::Stopping) => H1LoopStep::ShutdownAndContinue,
        H1Next::Signal(Phase::Over | Phase::Running) => H1LoopStep::Over,
      }
    } else {
      let mut req_fut = pin!(h1_conn.next_request());
      match poll_fn(|cx| {
        if let Some(phase) = wait_sig.check_ready() {
          return Poll::Ready(H1Next::Signal(phase));
        }
        if let Poll::Ready(res) = req_fut.as_mut().poll(cx) {
          return Poll::Ready(H1Next::Ready(res));
        }
        ready_requests = 0;
        if let Poll::Ready(phase) = wait_sig.as_mut().poll(cx) {
          return Poll::Ready(H1Next::Signal(phase));
        }
        Poll::Pending
      })
      .await
      {
        H1Next::Ready(Ok(Some(exchange))) => H1LoopStep::Exchange(exchange, false),
        H1Next::Ready(Ok(None)) => H1LoopStep::End,
        H1Next::Ready(Err(err)) => {
          fulmar_trace::debug!(error = %err, "server connection ended");
          H1LoopStep::End
        }
        H1Next::Signal(_) => H1LoopStep::Over,
      }
    };

    let (h1_exchange, stopping) = match step {
      H1LoopStep::Exchange(exchange, stopping) => (exchange, stopping),
      H1LoopStep::End => break,
      H1LoopStep::Over => return,
      H1LoopStep::ShutdownAndContinue => {
        if state.phase() == Phase::Over {
          return;
        }
        h1_conn.shutdown();
        shut_down = true;
        wait_sig.as_mut().get_mut().advance_to(Phase::Over);
        continue;
      }
    };
    served_any = true;
    ready_requests = ready_requests.saturating_add(1);

    // Recheck `Phase::Over` immediately before shutting down or invoking `handler(exchange)` in
    // case another task published `Over` while `next_request()` was completing synchronously.
    if state.phase() == Phase::Over {
      return;
    }
    if stopping {
      h1_conn.shutdown();
      shut_down = true;
      wait_sig.as_mut().get_mut().advance_to(Phase::Over);
    }

    let exchange = Exchange::from_h1(h1_exchange, alt_svc.clone());

    // Keep the handler future outside `drive_with` so that when `stop` interrupts `drive_with`
    // only the borrow of `connection` is dropped, `shutdown()` runs immediately, and `work`
    // resumes under a second `drive_with` until completion or `Phase::Over`.
    let mut work = pin!(handler(exchange));
    if !shut_down {
      let interrupted = {
        let mut drive_fut = pin!(h1_conn.drive_with(work.as_mut()));
        poll_fn(|cx| {
          if let Some(phase) = wait_sig.check_ready() {
            return Poll::Ready(Some(phase));
          }
          if drive_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
          }
          if let Poll::Ready(phase) = wait_sig.as_mut().poll(cx) {
            return Poll::Ready(Some(phase));
          }
          Poll::Pending
        })
        .await
      };
      if let Some(sig) = interrupted {
        if sig == Phase::Over {
          return;
        }
        h1_conn.shutdown();
        shut_down = true;
        wait_sig.as_mut().get_mut().advance_to(Phase::Over);
        let mut drive_fut = pin!(h1_conn.drive_with(work));
        let stopped = poll_fn(|cx| {
          if let Some(phase) = wait_sig.check_ready() {
            return Poll::Ready(Some(phase));
          }
          if drive_fut.as_mut().poll(cx).is_ready() {
            return Poll::Ready(None);
          }
          if let Poll::Ready(phase) = wait_sig.as_mut().poll(cx) {
            return Poll::Ready(Some(phase));
          }
          Poll::Pending
        })
        .await;
        if stopped.is_some() {
          return;
        }
      }
    } else {
      let mut drive_fut = pin!(h1_conn.drive_with(work));
      let stopped = poll_fn(|cx| {
        if let Some(phase) = wait_sig.check_ready() {
          return Poll::Ready(Some(phase));
        }
        if drive_fut.as_mut().poll(cx).is_ready() {
          return Poll::Ready(None);
        }
        if let Poll::Ready(phase) = wait_sig.as_mut().poll(cx) {
          return Poll::Ready(Some(phase));
        }
        Poll::Pending
      })
      .await;
      if stopped.is_some() {
        return;
      }
    }
  }
}

/// Active spawned-handler counter for one shared HTTP/2 or HTTP/3 connection so the connection
/// holds its place in [`ServeState`] until both its socket and its last handler have ended, and
/// never runs more handlers at once than the connection's concurrent-stream limit.
#[cfg(feature = "h2")]
struct ConnHandlersState {
  count: usize,
  wake_below: usize,
  waker: Option<Waker>,
}

#[cfg(feature = "h2")]
struct ConnHandlers {
  limit: usize,
  active: AtomicUsize,
  inner: Mutex<ConnHandlersState>,
}

#[cfg(feature = "h2")]
impl ConnHandlers {
  fn new(limit: usize) -> Arc<Self> {
    Arc::new(Self {
      limit: limit.max(1),
      active: AtomicUsize::new(0),
      inner: Mutex::new(ConnHandlersState {
        count: 0,
        wake_below: 0,
        waker: None,
      }),
    })
  }

  #[inline]
  fn is_at_limit(&self) -> bool {
    self.active.load(Ordering::Acquire) >= self.limit
  }

  fn acquire(self: &Arc<Self>) -> HandlerGuard {
    let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
    guard.count = guard.count.saturating_add(1);
    self.active.store(guard.count, Ordering::Release);
    HandlerGuard {
      handlers: Arc::clone(self),
    }
  }

  async fn wait_below(&self, target: usize) {
    struct ClearWaker<'a>(&'a ConnHandlers);
    impl Drop for ClearWaker<'_> {
      fn drop(&mut self) {
        let mut guard = self.0.inner.lock().unwrap_or_else(PoisonError::into_inner);
        guard.wake_below = 0;
        guard.waker = None;
      }
    }

    let _clear = ClearWaker(self);
    poll_fn(|cx| {
      let mut guard = self.inner.lock().unwrap_or_else(PoisonError::into_inner);
      if guard.count < target {
        guard.wake_below = 0;
        guard.waker = None;
        return Poll::Ready(());
      }
      guard.wake_below = target;
      guard.waker = Some(cx.waker().clone());
      Poll::Pending
    })
    .await;
  }

  async fn wait_for_slot(&self) {
    self.wait_below(self.limit).await;
  }

  async fn wait_zero(&self) {
    self.wait_below(1).await;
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
      guard.count = guard.count.saturating_sub(1);
      self.handlers.active.store(guard.count, Ordering::Release);
      if guard.count < guard.wake_below {
        guard.wake_below = 0;
        guard.waker.take()
      } else {
        None
      }
    };
    if let Some(waker) = waker {
      waker.wake();
    }
  }
}

#[cfg(feature = "h2")]
fn poll_h2_handler_once<F: Future + ?Sized>(work: Pin<&mut F>) -> Poll<F::Output> {
  // A pending future keeps this pin and its task polls it again unless the server is over, so a
  // wake before that poll need not be retained.
  let mut cx = Context::from_waker(Waker::noop());
  work.poll(&mut cx)
}

#[cfg(feature = "h2")]
fn clear_h2_seat<F>(seat: &mut Pin<Box<Option<F>>>) {
  if catch_unwind(AssertUnwindSafe(|| seat.set(None))).is_err() {
    fulmar_trace::warn!("server HTTP/2 handler panicked during drop");
  }
}

/// Owns a handler future that returned [`Poll::Pending`] on its first poll inside its pinned
/// seat, keeping panics in both [`Future::poll`] and [`Drop::drop`] isolated to that stream.
#[cfg(feature = "h2")]
struct SeatFuture<F> {
  seat: Pin<Box<Option<F>>>,
}

#[cfg(feature = "h2")]
impl<F: Future<Output = ()>> Future for SeatFuture<F> {
  type Output = ();

  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
    let polled = catch_unwind(AssertUnwindSafe(|| {
      let Some(fut) = self.seat.as_mut().as_pin_mut() else {
        return Poll::Ready(());
      };
      fut.poll(cx)
    }));
    match polled {
      Ok(Poll::Pending) => Poll::Pending,
      Ok(Poll::Ready(())) => {
        clear_h2_seat(&mut self.seat);
        Poll::Ready(())
      }
      Err(_) => {
        fulmar_trace::warn!("server HTTP/2 handler panicked");
        clear_h2_seat(&mut self.seat);
        Poll::Ready(())
      }
    }
  }
}

#[cfg(feature = "h2")]
impl<F> Drop for SeatFuture<F> {
  fn drop(&mut self) {
    clear_h2_seat(&mut self.seat);
  }
}

#[cfg(feature = "h2")]
async fn next_h2_request<N: Net, F>(
  connection: &mut ServerConnection<N>,
  ready_streak: &mut usize,
  ready_requests: &mut usize,
  seat: &mut Option<Pin<Box<Option<F>>>>,
) -> Result<Option<Exchange<N>>, fulmar_proto::Error> {
  poll_fn(|cx| {
    let result = connection.poll_next_shared_request(cx);
    if result.is_pending() {
      *ready_streak = 0;
      *ready_requests = 0;
      if seat.take().is_some() {
        #[cfg(test)]
        H2_SEAT_DROPS.with(|drops| drops.set(drops.get().saturating_add(1)));
      }
    }
    result
  })
  .await
}

#[cfg(feature = "h2")]
async fn run_shared_connection<N, H, F>(
  mut connection: ServerConnection<N>,
  handler: H,
  state: &Arc<ServeState>,
  mut wait_sig: Pin<&mut WaitSignal<'_>>,
) where
  N: Net,
  H: Fn(Exchange<N>) -> F + Clone + Send + 'static,
  F: Future<Output = ()> + Send + 'static,
{
  let handlers = ConnHandlers::new(connection.max_concurrent_streams());
  let mut seat: Option<Pin<Box<Option<F>>>> = None;
  let mut shut_down = false;
  let mut served_any = false;
  let mut ready_streak = 0usize;
  let mut ready_requests = 0usize;

  'outer: loop {
    let phase = state.phase();
    if phase == Phase::Over {
      break;
    }
    if phase == Phase::Stopping && !shut_down && served_any {
      connection.shutdown();
      shut_down = true;
      wait_sig.as_mut().get_mut().advance_to(Phase::Over);
    }
    if ready_requests >= MAX_READY_REQUESTS {
      ready_requests = 0;
      YieldOnce { yielded: false }.await;
      continue;
    }
    if handlers.is_at_limit() {
      ready_streak = 0;
      ready_requests = 0;
      while handlers.is_at_limit() {
        let wait_slot = handlers.wait_for_slot();
        let outcome = {
          let mut drive_fut = pin!(connection.drive_with(wait_slot));
          race_signal(drive_fut.as_mut(), wait_sig.as_mut()).await
        };
        match outcome {
          Either::Left(()) => {}
          Either::Right(Phase::Stopping) => {
            if state.phase() == Phase::Over {
              break 'outer;
            }
            if !shut_down {
              connection.shutdown();
              shut_down = true;
              wait_sig.as_mut().get_mut().advance_to(Phase::Over);
            }
          }
          Either::Right(Phase::Over | Phase::Running) => break 'outer,
        }
      }
      continue;
    }
    if ready_streak == H2_READY_LIMIT {
      #[cfg(test)]
      H2_FORCED_TURNS.with(|turns| turns.set(turns.get().saturating_add(1)));
      connection.drive_with(std::future::ready(())).await;
      ready_streak = 0;
      continue;
    }

    let (next, stopping) = if !shut_down {
      let outcome = {
        let mut req_fut = pin!(next_h2_request(
          &mut connection,
          &mut ready_streak,
          &mut ready_requests,
          &mut seat
        ));
        match race_signal(req_fut.as_mut(), wait_sig.as_mut()).await {
          Either::Left(res) => Ok((res, false)),
          Either::Right(Phase::Stopping) if !served_any => {
            match probe_stopping(req_fut.as_mut(), state) {
              Some(res) => Ok((res, true)),
              None if state.phase() == Phase::Over => Err(StoppedAction::Over),
              None => Err(StoppedAction::ShutdownAndContinue),
            }
          }
          Either::Right(Phase::Stopping) => Err(StoppedAction::ShutdownAndContinue),
          Either::Right(Phase::Over | Phase::Running) => Err(StoppedAction::Over),
        }
      };
      match outcome {
        Ok(pair) => pair,
        Err(StoppedAction::Over) => break,
        Err(StoppedAction::ShutdownAndContinue) => {
          if state.phase() == Phase::Over {
            break;
          }
          connection.shutdown();
          shut_down = true;
          wait_sig.as_mut().get_mut().advance_to(Phase::Over);
          continue;
        }
      }
    } else {
      let req_fut = pin!(next_h2_request(
        &mut connection,
        &mut ready_streak,
        &mut ready_requests,
        &mut seat
      ));
      match race_signal(req_fut, wait_sig.as_mut()).await {
        Either::Left(res) => (res, false),
        Either::Right(_) => break,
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
    served_any = true;
    ready_requests = ready_requests.saturating_add(1);

    if state.phase() == Phase::Over {
      drop(exchange);
      break;
    }
    if stopping {
      connection.shutdown();
      shut_down = true;
      wait_sig.as_mut().get_mut().advance_to(Phase::Over);
    }

    let Ok(handler) = catch_unwind(AssertUnwindSafe(|| handler.clone())) else {
      fulmar_trace::warn!("server HTTP/2 handler clone panicked; dropping exchange");
      drop(exchange);
      ready_streak = ready_streak.saturating_add(1);
      continue;
    };

    let phase = state.phase();
    if phase == Phase::Over {
      drop(exchange);
      break;
    }
    if phase == Phase::Stopping && !shut_down {
      connection.shutdown();
      shut_down = true;
      wait_sig.as_mut().get_mut().advance_to(Phase::Over);
    }

    let work_fut = catch_unwind(AssertUnwindSafe(|| handler(exchange)));
    if catch_unwind(AssertUnwindSafe(move || drop(handler))).is_err() {
      fulmar_trace::warn!("server HTTP/2 handler panicked during drop");
    }
    let Ok(work_fut) = work_fut else {
      fulmar_trace::warn!("server HTTP/2 handler panicked");
      ready_streak = ready_streak.saturating_add(1);
      continue;
    };

    let mut box_seat = seat.take().unwrap_or_else(|| Box::pin(None));
    box_seat.set(Some(work_fut));
    let polled = catch_unwind(AssertUnwindSafe(|| {
      let Some(fut) = box_seat.as_mut().as_pin_mut() else {
        return Poll::Ready(());
      };
      poll_h2_handler_once(fut)
    }));
    match polled {
      Ok(Poll::Ready(())) => {
        clear_h2_seat(&mut box_seat);
        seat = Some(box_seat);
        ready_streak = ready_streak.saturating_add(1);
      }
      Err(_) => {
        fulmar_trace::warn!("server HTTP/2 handler panicked");
        clear_h2_seat(&mut box_seat);
        seat = Some(box_seat);
        ready_streak = ready_streak.saturating_add(1);
      }
      Ok(Poll::Pending) => {
        #[cfg(test)]
        H2_BEFORE_SPAWN.with(|hook| {
          if let Some(hook) = hook.take() {
            hook();
          }
        });
        ready_streak = 0;
        // Keep the future before its guard even if the task is dropped without being polled.
        let guarded = (SeatFuture { seat: box_seat }, handlers.acquire());
        let task_state = Arc::clone(state);
        N::Runtime::spawn_detach(async move {
          let mut guarded = guarded;
          if task_state.phase() == Phase::Over {
            return;
          }
          let over = pin!(task_state.wait_for(Phase::Over));
          let _ = race_signal(Pin::new(&mut guarded.0), over).await;
        });
      }
    }
  }

  // Close the socket before waiting for every handler future to end or be dropped on `Phase::Over`.
  drop(seat);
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
    #[cfg(all(test, feature = "tokio"))]
    Incoming::PendingBoxed(fut) => {
      let stream = fut.await;
      options.accept_boxed(stream).await
    }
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

async fn sleep_until<R: RuntimeLite>(deadline: Instant) {
  if LazyTimer::<R>::now() >= deadline {
    return;
  }
  let _ = R::sleep_until(deadline.into()).await;
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::sync::atomic::AtomicUsize;

  struct CountingWaker(AtomicUsize);

  impl CountingWaker {
    fn new() -> Arc<Self> {
      Arc::new(Self(AtomicUsize::new(0)))
    }

    fn count(&self) -> usize {
      self.0.load(Ordering::SeqCst)
    }
  }

  impl Wake for CountingWaker {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }

    fn wake_by_ref(self: &Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  #[test]
  fn race_signal_ready_future_takes_no_lock() {
    let state = ServeState::new(16, None);
    let w = CountingWaker::new();
    let waker = Waker::from(Arc::clone(&w));
    let mut cx = Context::from_waker(&waker);

    // Hold the state mutex across poll AND drop of `race_signal` to prove neither locks.
    let guard = state.hold_lock_for_test();
    {
      let mut fut = pin!(std::future::ready(42usize));
      let mut wait_sig = pin!(state.wait_for(Phase::Over));
      let mut raced = pin!(race_signal(fut.as_mut(), wait_sig.as_mut()));
      assert!(matches!(
        raced.as_mut().poll(&mut cx),
        Poll::Ready(Either::Left(42))
      ));
    }
    drop(guard);
    assert_eq!(state.active_count(), 0);
  }

  #[test]
  fn race_signal_checks_phase_before_polling_ready_future() {
    let state = ServeState::new(16, None);
    state.set_phase(Phase::Over);

    let polled = AtomicBool::new(false);
    let w = CountingWaker::new();
    let waker = Waker::from(Arc::clone(&w));
    let mut cx = Context::from_waker(&waker);

    let _guard = state.hold_lock_for_test();
    let mut fut = pin!(poll_fn(|_| -> Poll<()> {
      polled.store(true, Ordering::SeqCst);
      Poll::Ready(())
    }));
    let mut wait_sig = pin!(state.wait_for(Phase::Over));
    let mut raced = pin!(race_signal(fut.as_mut(), wait_sig.as_mut()));
    assert!(matches!(
      raced.as_mut().poll(&mut cx),
      Poll::Ready(Either::Right(Phase::Over))
    ));
    assert!(
      !polled.load(Ordering::SeqCst),
      "signal phase must take precedence before polling the future"
    );
  }

  #[test]
  fn race_signal_registers_only_when_future_pending_and_wakes() {
    let state = ServeState::new(16, None);
    let w = CountingWaker::new();
    let waker = Waker::from(Arc::clone(&w));
    let mut cx = Context::from_waker(&waker);

    let mut fut = pin!(std::future::pending::<()>());
    let mut wait_sig = pin!(state.wait_for(Phase::Over));
    let mut raced = pin!(race_signal(fut.as_mut(), wait_sig.as_mut()));
    assert!(matches!(raced.as_mut().poll(&mut cx), Poll::Pending));

    state.set_phase(Phase::Over);
    assert_eq!(w.count(), 1);
    assert!(matches!(
      raced.as_mut().poll(&mut cx),
      Poll::Ready(Either::Right(Phase::Over))
    ));
  }

  #[cfg(feature = "tokio")]
  #[tokio::test]
  async fn h1_connection_yields_after_ready_request_cap() {
    use fulmar_net::{AcceptorOptions, NetStream};
    use fulmar_proto::{ConnectInfo, Response, StatusCode};
    use futures_util::io::{AsyncRead, AsyncWrite};

    type TokioNet = agnostic_net::tokio::Net;
    type TokioTcp = <TokioNet as Net>::TcpStream;

    /// Stream that always has one more HTTP/1.1 request immediately readable (up to `limit`) and
    /// always accepts writes synchronously without ever returning `Poll::Pending`.
    struct EndlessReadyH1 {
      request: &'static [u8],
      offset: usize,
      remaining: usize,
    }

    impl AsyncRead for EndlessReadyH1 {
      fn poll_read(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        if self.remaining == 0 {
          return Poll::Ready(Ok(0));
        }
        let mut written = 0usize;
        while written < buf.len() && self.remaining > 0 {
          let src = &self.request[self.offset..];
          let take = src.len().min(buf.len() - written);
          buf[written..written + take].copy_from_slice(&src[..take]);
          written += take;
          self.offset += take;
          if self.offset == self.request.len() {
            self.offset = 0;
            self.remaining -= 1;
          }
        }
        Poll::Ready(Ok(written))
      }
    }

    impl AsyncWrite for EndlessReadyH1 {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    let duplex = EndlessReadyH1 {
      request: b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n",
      offset: 0,
      remaining: 100_000,
    };
    let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
    #[cfg(feature = "h2")]
    let options = options.with_h2_prior_knowledge(false);
    let stream = NetStream::<TokioTcp>::boxed(duplex, ConnectInfo::new(None));
    let connection = options.accept_boxed(stream).await.unwrap();

    let state = ServeState::new(1, None);
    let handled = Arc::new(AtomicUsize::new(0));
    let handled_h = Arc::clone(&handled);
    let handler = move |exchange: Exchange<TokioNet>| {
      let handled = Arc::clone(&handled_h);
      async move {
        handled.fetch_add(1, Ordering::SeqCst);
        let (_, resp) = exchange.into_parts();
        let _ = resp
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await;
      }
    };

    let mut wait = pin!(state.wait_for(Phase::Stopping));
    let mut server = pin!(run_h1_connection(
      connection,
      handler,
      &state,
      wait.as_mut()
    ));
    let woken = CountingWaker::new();
    let waker = Waker::from(Arc::clone(&woken));
    let mut cx = Context::from_waker(&waker);

    assert!(
      server.as_mut().poll(&mut cx).is_pending(),
      "one poll of run_h1_connection must yield instead of draining all 100,000 requests"
    );
    let count = handled.load(Ordering::SeqCst);
    assert!(
      count > 0 && count <= 128,
      "run_h1_connection handled {count} requests in one poll (expected 1..=128)"
    );
    assert!(
      woken.count() >= 1,
      "yielding run_h1_connection must wake its waker"
    );
  }

  #[cfg(feature = "tokio")]
  #[tokio::test(start_paused = true)]
  async fn drain_counts_limit_from_stop_moment() {
    use std::net::{IpAddr, Ipv4Addr};

    type TokioNet = agnostic_net::tokio::Net;

    let state = ServeState::new(1, None);
    let _held = state
      .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
      .expect("place");

    // Simulate a `stop` moment that occurred 9 seconds before `drain` began.
    let stopped_at = LazyTimer::<<TokioNet as Net>::Runtime>::now();
    tokio::time::advance(Duration::from_secs(9)).await;

    let t0 = tokio::time::Instant::now();
    let still_open = drain::<TokioNet>(
      &state,
      stopped_at,
      Some(Duration::from_secs(10)),
      ready(()),
      ready(()),
    )
    .await;
    let waited = tokio::time::Instant::now().duration_since(t0);
    assert_eq!(still_open, 1);
    assert_eq!(
      waited,
      Duration::from_secs(1) + UNPOLLED_GRACE,
      "drain must cut 1s after a stop moment that lies 9s behind a 10s limit (plus unpolled grace)"
    );
  }

  #[cfg(feature = "tokio")]
  #[test]
  fn run_connection_unpolled_drop_preserves_guard_order_and_stays_small() {
    use fulmar_net::AcceptorOptions;
    use fulmar_proto::ConnectInfo;
    use futures_util::io::{AsyncRead, AsyncWrite};
    use std::net::{IpAddr, Ipv4Addr};

    type TokioNet = agnostic_net::tokio::Net;
    type TokioTcp = <TokioNet as Net>::TcpStream;

    struct DropOrderStream {
      state: Arc<ServeState>,
      saw_active_on_drop: Arc<AtomicUsize>,
    }

    impl AsyncRead for DropOrderStream {
      fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        Poll::Pending
      }
    }

    impl AsyncWrite for DropOrderStream {
      fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        Poll::Ready(Ok(buf.len()))
      }

      fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }

      fn poll_close(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
      }
    }

    impl Drop for DropOrderStream {
      fn drop(&mut self) {
        self
          .saw_active_on_drop
          .store(self.state.active_count(), Ordering::SeqCst);
      }
    }

    let state = ServeState::new(1, None);
    let guard = state
      .try_acquire(IpAddr::V4(Ipv4Addr::LOCALHOST))
      .expect("place");
    let task_guard = state.start_task();
    let saw_active_on_drop = Arc::new(AtomicUsize::new(99));
    let stream = NetStream::<TokioTcp>::boxed(
      DropOrderStream {
        state: Arc::clone(&state),
        saw_active_on_drop: Arc::clone(&saw_active_on_drop),
      },
      ConnectInfo::new(None),
    );
    let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
    let fut = run_connection(
      Incoming::Boxed(stream),
      options,
      |_exchange: Exchange<TokioNet>| async {},
      Arc::clone(&state),
    );
    assert!(
      std::mem::size_of_val(&fut) <= 64,
      "ConnectionPhase shell must stay tiny (got {} B)",
      std::mem::size_of_val(&fut)
    );
    let task = ConnectionTask::new(fut, guard, task_guard);
    drop(task);
    assert_eq!(saw_active_on_drop.load(Ordering::SeqCst), 1);
    assert_eq!(state.active_count(), 0);
  }

  #[cfg(all(feature = "h2", feature = "tokio"))]
  mod h2_dispatch {
    use super::*;
    use fulmar_net::{AcceptorOptions, Duplex, NetStream};
    use fulmar_proto::{ConnectInfo, Response, StatusCode};
    use futures_util::io::{AsyncRead, AsyncWrite};
    use http_sim::{
      End, Plan,
      h2::{H2Client, ScriptControl},
      link,
    };
    use std::sync::Mutex;
    use tokio::sync::oneshot;

    type TokioNet = agnostic_net::tokio::Net;
    type TokioTcp = <TokioNet as Net>::TcpStream;

    async fn accept(client: &mut H2Client, server: impl Duplex) -> ServerConnection<TokioNet> {
      client.flush().await.unwrap();
      let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();
      let stream = NetStream::<TokioTcp>::boxed(server, ConnectInfo::new(None));
      options.accept_boxed(stream).await.unwrap()
    }

    fn get(client: &mut H2Client, path: &str) -> fulmar_h2::proto::StreamId {
      client
        .send_request("GET", "http", "localhost", path, &[], Vec::new(), None)
        .unwrap()
    }

    fn read_client(client: &mut H2Client) {
      let mut cx = Context::from_waker(Waker::noop());
      let mut read = pin!(client.run_script(|_, _| ScriptControl::Continue));
      let _ = read.as_mut().poll(&mut cx);
    }

    #[tokio::test(start_paused = true)]
    async fn ready_handler_is_polled_without_spawning() {
      let (client_end, server_end) = link(940, Plan::new());
      let mut client = H2Client::new(client_end);
      get(&mut client, "/ready");
      let connection = accept(&mut client, server_end).await;
      let state = ServeState::new(1, None);
      let polls = Arc::new(AtomicUsize::new(0));
      let handler_polls = Arc::clone(&polls);
      let handler = move |exchange: Exchange<TokioNet>| {
        let handler_polls = Arc::clone(&handler_polls);
        async move {
          poll_fn(|cx| {
            assert!(cx.waker().will_wake(Waker::noop()));
            handler_polls.fetch_add(1, Ordering::SeqCst);
            Poll::Ready(())
          })
          .await;
          drop(exchange);
        }
      };
      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let mut cx = Context::from_waker(Waker::noop());
      let metrics = tokio::runtime::Handle::current().metrics();
      let before = metrics.num_alive_tasks();
      assert!(server.as_mut().poll(&mut cx).is_pending());
      assert_eq!(metrics.num_alive_tasks(), before, "ready handler spawned");
      assert_eq!(polls.load(Ordering::SeqCst), 1);
    }

    struct PollObservation {
      address: usize,
      noop_waker: bool,
      connection_waker: bool,
    }

    struct GapProbe {
      receiver: oneshot::Receiver<()>,
      connection_waker: Waker,
      observations: Arc<Mutex<Vec<PollObservation>>>,
    }

    impl Future for GapProbe {
      type Output = ();

      fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let address = self.as_ref().get_ref() as *const Self as usize;
        self.observations.lock().unwrap().push(PollObservation {
          address,
          noop_waker: cx.waker().will_wake(Waker::noop()),
          connection_waker: cx.waker().will_wake(&self.connection_waker),
        });
        Pin::new(&mut self.receiver)
          .poll(cx)
          .map(|result| result.unwrap())
      }
    }

    #[tokio::test(start_paused = true)]
    async fn pending_handler_is_repolled_with_its_pin_and_waker() {
      let (client_end, server_end) = link(941, Plan::new());
      let mut client = H2Client::new(client_end);
      get(&mut client, "/pending");
      let connection = accept(&mut client, server_end).await;
      let state = ServeState::new(1, None);
      let observations = Arc::new(Mutex::new(Vec::new()));
      let (sender, receiver) = oneshot::channel();
      let connection_waker = Waker::from(CountingWaker::new());
      let probe = Arc::new(Mutex::new(Some(GapProbe {
        receiver,
        connection_waker: connection_waker.clone(),
        observations: Arc::clone(&observations),
      })));
      let hook_observations = Arc::clone(&observations);
      super::super::H2_BEFORE_SPAWN.with(|hook| {
        assert!(hook.borrow().is_none());
        *hook.borrow_mut() = Some(Box::new(move || {
          assert_eq!(hook_observations.lock().unwrap().len(), 1);
          sender.send(()).unwrap();
        }));
      });
      let completed = Arc::new(AtomicBool::new(false));
      let handler_completed = Arc::clone(&completed);
      let handler = move |exchange: Exchange<TokioNet>| {
        let probe = probe.lock().unwrap().take().unwrap();
        let handler_completed = Arc::clone(&handler_completed);
        async move {
          probe.await;
          handler_completed.store(true, Ordering::SeqCst);
          drop(exchange);
        }
      };
      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let mut cx = Context::from_waker(&connection_waker);
      let metrics = tokio::runtime::Handle::current().metrics();
      let before = metrics.num_alive_tasks();
      assert!(server.as_mut().poll(&mut cx).is_pending());
      assert_eq!(metrics.num_alive_tasks(), before.saturating_add(1));
      assert_eq!(observations.lock().unwrap().len(), 1);

      for _ in 0..8 {
        tokio::task::yield_now().await;
      }
      assert!(
        completed.load(Ordering::SeqCst),
        "pending handler did not resume"
      );
      let observed = observations.lock().unwrap();
      assert_eq!(observed.len(), 2);
      assert_eq!(
        observed[0].address, observed[1].address,
        "the pinned future moved"
      );
      assert!(
        observed[0].noop_waker,
        "the first poll must use the noop waker"
      );
      assert!(
        !observed[1].noop_waker,
        "the spawned poll must use its task waker"
      );
      assert!(
        !observed[0].connection_waker && !observed[1].connection_waker,
        "the handler used the connection waker"
      );
    }

    #[tokio::test(start_paused = true)]
    async fn a_first_poll_panic_ends_only_its_stream() {
      let (client_end, server_end) = link(942, Plan::new());
      let mut client = H2Client::new(client_end);
      let panicked = get(&mut client, "/panic");
      let connection = accept(&mut client, server_end).await;
      let state = ServeState::new(1, None);
      let handler = |exchange: Exchange<TokioNet>| async move {
        if exchange.request().head().path() == "/panic" {
          panic!("handler panic");
        }
        let (_, responder) = exchange.into_parts();
        responder
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await
          .unwrap();
      };
      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let mut cx = Context::from_waker(Waker::noop());
      for _ in 0..16 {
        assert!(server.as_mut().poll(&mut cx).is_pending());
        read_client(&mut client);
        if client
          .stream(panicked)
          .is_some_and(|stream| stream.end_stream)
        {
          break;
        }
      }
      let failed = client.stream(panicked).unwrap();
      assert_eq!(failed.status(), Some("500"));
      assert!(failed.end_stream);

      let later = get(&mut client, "/later");
      client.flush().await.unwrap();
      for _ in 0..16 {
        assert!(server.as_mut().poll(&mut cx).is_pending());
        read_client(&mut client);
        if client.stream(later).is_some_and(|stream| stream.end_stream) {
          break;
        }
      }
      let response = client.stream(later).unwrap();
      assert_eq!(response.status(), Some("200"));
      assert_eq!(response.data, b"ok");
      assert!(response.end_stream);
    }

    struct PhaseOnClone {
      state: Arc<ServeState>,
      target: Phase,
      enabled: bool,
    }

    impl Clone for PhaseOnClone {
      fn clone(&self) -> Self {
        if self.enabled {
          self.state.set_phase(self.target);
        }
        Self {
          state: Arc::clone(&self.state),
          target: self.target,
          enabled: self.enabled,
        }
      }
    }

    #[tokio::test(start_paused = true)]
    async fn over_stops_before_the_first_poll_even_after_clone() {
      for transition_on_clone in [false, true] {
        let (client_end, server_end) = link(943, Plan::new());
        let mut client = H2Client::new(client_end);
        get(&mut client, "/over");
        let connection = accept(&mut client, server_end).await;
        let state = ServeState::new(1, None);
        if !transition_on_clone {
          state.set_phase(Phase::Over);
        }
        let transition = PhaseOnClone {
          state: Arc::clone(&state),
          target: Phase::Over,
          enabled: transition_on_clone,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = Arc::clone(&calls);
        let handler = move |exchange: Exchange<TokioNet>| {
          let _ = &transition;
          let handler_calls = Arc::clone(&handler_calls);
          async move {
            handler_calls.fetch_add(1, Ordering::SeqCst);
            drop(exchange);
          }
        };
        let mut wait = pin!(state.wait_for(Phase::Stopping));
        let mut server = pin!(run_shared_connection(
          connection,
          handler,
          &state,
          wait.as_mut()
        ));
        let mut cx = Context::from_waker(Waker::noop());
        assert!(server.as_mut().poll(&mut cx).is_ready());
        assert_eq!(state.phase(), Phase::Over);
        assert_eq!(calls.load(Ordering::SeqCst), 0);
      }
    }

    #[tokio::test(start_paused = true)]
    async fn stopping_finishes_a_buffered_request_even_after_clone() {
      for transition_on_clone in [false, true] {
        let (client_end, server_end) = link(944, Plan::new());
        let mut client = H2Client::new(client_end);
        let sid = get(&mut client, "/stopping");
        let connection = accept(&mut client, server_end).await;
        let state = ServeState::new(1, None);
        if !transition_on_clone {
          state.set_phase(Phase::Stopping);
        }
        let transition = PhaseOnClone {
          state: Arc::clone(&state),
          target: Phase::Stopping,
          enabled: transition_on_clone,
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let handler_calls = Arc::clone(&calls);
        let handler_state = Arc::clone(&state);
        let handler = move |exchange: Exchange<TokioNet>| {
          let _ = &transition;
          let handler_calls = Arc::clone(&handler_calls);
          let handler_state = Arc::clone(&handler_state);
          async move {
            assert_eq!(handler_state.phase(), Phase::Stopping);
            handler_calls.fetch_add(1, Ordering::SeqCst);
            let (_, responder) = exchange.into_parts();
            responder
              .respond(Response::new(StatusCode::OK).with_body("drained"))
              .await
              .unwrap();
          }
        };
        let mut wait = pin!(state.wait_for(Phase::Stopping));
        let mut server = pin!(run_shared_connection(
          connection,
          handler,
          &state,
          wait.as_mut()
        ));
        let mut cx = Context::from_waker(Waker::noop());
        let mut done = false;
        for _ in 0..16 {
          if !done {
            done = server.as_mut().poll(&mut cx).is_ready();
          }
          read_client(&mut client);
          if client.stream(sid).is_some_and(|stream| stream.end_stream) {
            break;
          }
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let response = client.stream(sid).unwrap();
        assert_eq!(response.status(), Some("200"));
        assert_eq!(response.data, b"drained");
        assert!(response.end_stream);
        assert!(!client.report().goaways.is_empty());
      }
    }

    #[tokio::test(start_paused = true)]
    async fn serial_requests_do_not_force_connection_turns() {
      H2_FORCED_TURNS.with(|turns| turns.set(0));
      let (client_end, server_end) = link(946, Plan::new());
      let mut client = H2Client::new(client_end);
      let connection = accept(&mut client, server_end).await;
      let state = ServeState::new(1, None);
      let handler = |exchange: Exchange<TokioNet>| async move {
        let (_, responder) = exchange.into_parts();
        responder
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await
          .unwrap();
      };
      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let mut cx = Context::from_waker(Waker::noop());
      let mut completed = 0usize;

      for _ in 0..100 {
        let sid = get(&mut client, "/serial");
        client.flush().await.unwrap();
        for _ in 0..32 {
          assert!(server.as_mut().poll(&mut cx).is_pending());
          read_client(&mut client);
          if client.stream(sid).is_some_and(|stream| stream.end_stream) {
            break;
          }
        }
        let response = client.stream(sid).expect("serial response is missing");
        assert_eq!(response.status(), Some("200"));
        assert_eq!(response.data, b"ok");
        assert!(response.end_stream, "serial response is incomplete");
        completed = completed.saturating_add(1);
      }

      assert_eq!(completed, 100);
      H2_FORCED_TURNS.with(|turns| {
        assert_eq!(turns.get(), 0, "serial requests triggered forced turns");
      });
    }

    const PING: [u8; 8] = *b"dispatch";

    struct ObservedEnd {
      inner: End,
      bytes: Vec<u8>,
      calls: Arc<AtomicUsize>,
      ack_at: Arc<AtomicUsize>,
    }

    impl AsyncRead for ObservedEnd {
      fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
      ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
      }
    }

    impl AsyncWrite for ObservedEnd {
      fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
      ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let result = Pin::new(&mut this.inner).poll_write(cx, buf);
        if let Poll::Ready(Ok(n)) = result {
          this.bytes.extend_from_slice(&buf[..n]);
          while this.bytes.len() >= 9 {
            let length =
              u32::from_be_bytes([0, this.bytes[0], this.bytes[1], this.bytes[2]]) as usize;
            let end = 9usize.saturating_add(length);
            if this.bytes.len() < end {
              break;
            }
            if length == 8
              && this.bytes[3] == 6
              && this.bytes[4] & 1 != 0
              && this.bytes[5..9] == [0, 0, 0, 0]
              && this.bytes[9..17] == PING
            {
              this
                .ack_at
                .store(this.calls.load(Ordering::SeqCst), Ordering::SeqCst);
            }
            this.bytes.drain(..end);
          }
        }
        result
      }

      fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
      }

      fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_close(cx)
      }
    }

    #[tokio::test(start_paused = true)]
    async fn ready_handlers_drive_ping_before_the_limit() {
      let (client_end, server_end) = link(945, Plan::new());
      let mut client = H2Client::new(client_end);
      for _ in 0..H2_READY_LIMIT.saturating_add(16) {
        get(&mut client, "/ready");
      }
      let calls = Arc::new(AtomicUsize::new(0));
      let ack_at = Arc::new(AtomicUsize::new(usize::MAX));
      let observed = ObservedEnd {
        inner: server_end,
        bytes: Vec::new(),
        calls: Arc::clone(&calls),
        ack_at: Arc::clone(&ack_at),
      };
      let connection = accept(&mut client, observed).await;
      let client = Arc::new(Mutex::new(client));
      let handler_client = Arc::clone(&client);
      let handler_calls = Arc::clone(&calls);
      let handler = move |exchange: Exchange<TokioNet>| {
        let client = Arc::clone(&handler_client);
        let calls = Arc::clone(&handler_calls);
        async move {
          if calls.fetch_add(1, Ordering::SeqCst) == 0 {
            let mut client = client.lock().unwrap();
            client.send_ping(PING).unwrap();
            let mut flush = pin!(client.flush());
            let mut cx = Context::from_waker(Waker::noop());
            assert!(matches!(flush.as_mut().poll(&mut cx), Poll::Ready(Ok(()))));
          }
          drop(exchange);
        }
      };
      let state = ServeState::new(1, None);
      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let mut cx = Context::from_waker(Waker::noop());
      for _ in 0..32 {
        assert!(server.as_mut().poll(&mut cx).is_pending());
        if calls.load(Ordering::SeqCst) > H2_READY_LIMIT
          && ack_at.load(Ordering::SeqCst) != usize::MAX
        {
          break;
        }
      }
      assert!(calls.load(Ordering::SeqCst) > H2_READY_LIMIT);
      assert!(
        ack_at.load(Ordering::SeqCst) <= H2_READY_LIMIT,
        "PING was not driven at the ready limit"
      );
      read_client(&mut client.lock().unwrap());
      assert!(
        client
          .lock()
          .unwrap()
          .report()
          .pings
          .contains(&(PING, true))
      );
    }

    struct AddressProbe {
      addrs: Arc<Mutex<Vec<usize>>>,
    }

    impl Future for AddressProbe {
      type Output = ();

      fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<()> {
        let addr = self.as_ref().get_ref() as *const Self as usize;
        self.addrs.lock().unwrap().push(addr);
        Poll::Ready(())
      }
    }

    #[tokio::test(start_paused = true)]
    async fn ready_handlers_reuse_their_seat() {
      let (client_end, server_end) = link(947, Plan::new());
      let mut client = H2Client::new(client_end);
      let sids: Vec<_> = (0..10).map(|_| get(&mut client, "/reuse")).collect();
      let connection = accept(&mut client, server_end).await;
      let state = ServeState::new(1, None);
      let addrs = Arc::new(Mutex::new(Vec::new()));
      let handler_addrs = Arc::clone(&addrs);
      let handler = move |exchange: Exchange<TokioNet>| {
        let addrs = Arc::clone(&handler_addrs);
        async move {
          AddressProbe { addrs }.await;
          let (_, responder) = exchange.into_parts();
          responder
            .respond(Response::new(StatusCode::OK).with_body("ok"))
            .await
            .unwrap();
        }
      };
      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let mut cx = Context::from_waker(Waker::noop());
      for _ in 0..32 {
        assert!(server.as_mut().poll(&mut cx).is_pending());
        read_client(&mut client);
        if sids
          .iter()
          .all(|&sid| client.stream(sid).is_some_and(|stream| stream.end_stream))
        {
          break;
        }
      }
      for sid in sids {
        let response = client.stream(sid).unwrap();
        assert_eq!(response.status(), Some("200"));
        assert_eq!(response.data, b"ok");
        assert!(response.end_stream);
      }
      let recorded = addrs.lock().unwrap();
      assert_eq!(recorded.len(), 10);
      assert!(
        recorded.windows(2).all(|pair| pair[0] == pair[1]),
        "ready handlers must reuse the same pinned seat: {recorded:?}"
      );
    }

    #[tokio::test(start_paused = true)]
    async fn pending_handler_gives_seat_away_and_next_handler_gets_fresh_seat() {
      let (client_end, server_end) = link(948, Plan::new());
      let mut client = H2Client::new(client_end);
      let slow_sid = get(&mut client, "/slow");
      let fast1_sid = get(&mut client, "/fast1");
      let fast2_sid = get(&mut client, "/fast2");
      let connection = accept(&mut client, server_end).await;
      let state = ServeState::new(1, None);
      let (tx, rx) = oneshot::channel::<()>();
      let rx = Arc::new(Mutex::new(Some(rx)));
      let slow_addrs = Arc::new(Mutex::new(Vec::new()));
      let fast_addrs = Arc::new(Mutex::new(Vec::new()));

      struct SlotWait {
        rx: Option<oneshot::Receiver<()>>,
        addrs: Arc<Mutex<Vec<usize>>>,
      }

      impl Future for SlotWait {
        type Output = ();

        fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
          let addr = self.as_ref().get_ref() as *const Self as usize;
          self.addrs.lock().unwrap().push(addr);
          let Some(rx) = self.rx.as_mut() else {
            return Poll::Ready(());
          };
          match Pin::new(rx).poll(cx) {
            Poll::Ready(res) => {
              res.unwrap();
              self.rx = None;
              Poll::Ready(())
            }
            Poll::Pending => Poll::Pending,
          }
        }
      }

      let h_rx = Arc::clone(&rx);
      let h_slow = Arc::clone(&slow_addrs);
      let h_fast = Arc::clone(&fast_addrs);
      let handler = move |exchange: Exchange<TokioNet>| {
        let is_slow = exchange.request().head().path() == "/slow";
        let rx = if is_slow {
          h_rx.lock().unwrap().take()
        } else {
          None
        };
        let addrs = if is_slow {
          Arc::clone(&h_slow)
        } else {
          Arc::clone(&h_fast)
        };
        async move {
          SlotWait { rx, addrs }.await;
          let (_, responder) = exchange.into_parts();
          let body = if is_slow { "slow" } else { "fast" };
          responder
            .respond(Response::new(StatusCode::OK).with_body(body))
            .await
            .unwrap();
        }
      };

      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let mut cx = Context::from_waker(Waker::noop());
      for _ in 0..16 {
        assert!(server.as_mut().poll(&mut cx).is_pending());
        read_client(&mut client);
        if client
          .stream(fast1_sid)
          .is_some_and(|stream| stream.end_stream)
          && client
            .stream(fast2_sid)
            .is_some_and(|stream| stream.end_stream)
        {
          break;
        }
      }
      assert_eq!(client.stream(fast1_sid).unwrap().data, b"fast");
      assert_eq!(client.stream(fast2_sid).unwrap().data, b"fast");
      assert!(
        client
          .stream(slow_sid)
          .is_none_or(|stream| !stream.end_stream),
        "slow handler must still be waiting"
      );

      tx.send(()).unwrap();
      for _ in 0..16 {
        tokio::task::yield_now().await;
        assert!(server.as_mut().poll(&mut cx).is_pending());
        read_client(&mut client);
        if client
          .stream(slow_sid)
          .is_some_and(|stream| stream.end_stream)
        {
          break;
        }
      }
      let slow_resp = client.stream(slow_sid).unwrap();
      assert_eq!(slow_resp.status(), Some("200"));
      assert_eq!(slow_resp.data, b"slow");
      assert!(slow_resp.end_stream);

      let slow_obs = slow_addrs.lock().unwrap();
      let fast_obs = fast_addrs.lock().unwrap();
      assert_eq!(slow_obs.len(), 2);
      assert_eq!(
        slow_obs[0], slow_obs[1],
        "pending handler must keep its pinned seat address"
      );
      assert_eq!(fast_obs.len(), 2);
      assert_ne!(
        fast_obs[0], slow_obs[0],
        "next handler must allocate a fresh seat while the pending handler holds the old one"
      );
      assert_eq!(
        fast_obs[0], fast_obs[1],
        "subsequent ready handlers must reuse the fresh seat"
      );
    }

    enum DropCase {
      ReadyPanicDrop,
      PollAndDropPanic,
      PendingPanicDrop(oneshot::Receiver<()>),
      CancelPanicDrop(oneshot::Receiver<()>),
      Ok,
    }

    struct DropPanicFuture {
      case: DropCase,
      exchange: Option<Exchange<TokioNet>>,
      respond: Option<Pin<Box<dyn Future<Output = ()> + Send>>>,
      panic_on_drop: bool,
    }

    impl Future for DropPanicFuture {
      type Output = ();

      fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        let this = self.get_mut();
        if let Some(respond) = this.respond.as_mut() {
          return respond.as_mut().poll(cx);
        }
        match &mut this.case {
          DropCase::ReadyPanicDrop => Poll::Ready(()),
          DropCase::PollAndDropPanic => panic!("first-poll panic before drop panic"),
          DropCase::PendingPanicDrop(rx) => match Pin::new(rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(res) => {
              res.unwrap();
              let exchange = this.exchange.take().unwrap();
              let mut fut = Box::pin(async move {
                let (_, responder) = exchange.into_parts();
                let _ = responder
                  .respond(Response::new(StatusCode::OK).with_body("pending-ok"))
                  .await;
              });
              let poll = fut.as_mut().poll(cx);
              if poll.is_pending() {
                this.respond = Some(fut);
              }
              poll
            }
          },
          DropCase::CancelPanicDrop(rx) => match Pin::new(rx).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(_) => Poll::Ready(()),
          },
          DropCase::Ok => {
            let exchange = this.exchange.take().unwrap();
            let mut fut = Box::pin(async move {
              let (_, responder) = exchange.into_parts();
              responder
                .respond(Response::new(StatusCode::OK).with_body("ok"))
                .await
                .unwrap();
            });
            let poll = fut.as_mut().poll(cx);
            if poll.is_pending() {
              this.respond = Some(fut);
            }
            poll
          }
        }
      }
    }

    impl Drop for DropPanicFuture {
      fn drop(&mut self) {
        if self.panic_on_drop {
          panic!("drop panic");
        }
      }
    }

    #[tokio::test(start_paused = true)]
    async fn a_drop_panic_ends_only_its_stream() {
      let (client_end, server_end) = link(949, Plan::new());
      let mut client = H2Client::new(client_end);
      let ready_drop = get(&mut client, "/ready-drop");
      let poll_and_drop = get(&mut client, "/poll-and-drop");
      let pending_drop = get(&mut client, "/pending-drop");
      let connection = accept(&mut client, server_end).await;
      let state = ServeState::new(1, None);
      let (tx_done, rx_done) = oneshot::channel::<()>();
      let rx_done = Arc::new(Mutex::new(Some(rx_done)));
      let (_tx_over, rx_over) = oneshot::channel::<()>();
      let rx_over = Arc::new(Mutex::new(Some(rx_over)));

      let h_done = Arc::clone(&rx_done);
      let h_over = Arc::clone(&rx_over);
      let handler = move |exchange: Exchange<TokioNet>| {
        let (case, panic_on_drop) = match exchange.request().head().path() {
          "/ready-drop" => (DropCase::ReadyPanicDrop, true),
          "/poll-and-drop" => (DropCase::PollAndDropPanic, true),
          "/pending-drop" => (
            DropCase::PendingPanicDrop(h_done.lock().unwrap().take().unwrap()),
            true,
          ),
          "/cancel-drop" => (
            DropCase::CancelPanicDrop(h_over.lock().unwrap().take().unwrap()),
            true,
          ),
          _ => (DropCase::Ok, false),
        };
        DropPanicFuture {
          case,
          exchange: Some(exchange),
          respond: None,
          panic_on_drop,
        }
      };

      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let mut cx = Context::from_waker(Waker::noop());
      for _ in 0..16 {
        assert!(server.as_mut().poll(&mut cx).is_pending());
        read_client(&mut client);
        if client
          .stream(ready_drop)
          .is_some_and(|stream| stream.end_stream)
          && client
            .stream(poll_and_drop)
            .is_some_and(|stream| stream.end_stream)
        {
          break;
        }
      }
      assert_eq!(client.stream(ready_drop).unwrap().status(), Some("500"));
      assert_eq!(client.stream(poll_and_drop).unwrap().status(), Some("500"));

      tx_done.send(()).unwrap();
      for _ in 0..16 {
        tokio::task::yield_now().await;
        assert!(server.as_mut().poll(&mut cx).is_pending());
        read_client(&mut client);
        if client
          .stream(pending_drop)
          .is_some_and(|stream| stream.end_stream)
        {
          break;
        }
      }
      assert_eq!(client.stream(pending_drop).unwrap().status(), Some("200"));
      assert_eq!(client.stream(pending_drop).unwrap().data, b"pending-ok");

      // A normal request behind all three drop panics still succeeds on the same connection.
      let ok_sid = get(&mut client, "/ok");
      client.flush().await.unwrap();
      for _ in 0..16 {
        assert!(server.as_mut().poll(&mut cx).is_pending());
        read_client(&mut client);
        if client
          .stream(ok_sid)
          .is_some_and(|stream| stream.end_stream)
        {
          break;
        }
      }
      assert_eq!(client.stream(ok_sid).unwrap().status(), Some("200"));
      assert_eq!(client.stream(ok_sid).unwrap().data, b"ok");

      // A parked handler whose `Drop` panics when cancelled by `Phase::Over` must still let
      // `run_shared_connection` exit cleanly.
      let _cancel_sid = get(&mut client, "/cancel-drop");
      client.flush().await.unwrap();
      for _ in 0..8 {
        assert!(server.as_mut().poll(&mut cx).is_pending());
      }
      state.set_phase(Phase::Over);
      let mut finished = false;
      for _ in 0..32 {
        tokio::task::yield_now().await;
        if server.as_mut().poll(&mut cx).is_ready() {
          finished = true;
          break;
        }
      }
      assert!(
        finished,
        "connection must finish cleanly when a cancelled handler panics in Drop"
      );
    }

    #[tokio::test(start_paused = true)]
    async fn waiting_connection_releases_seat_without_clock() {
      H2_SEAT_DROPS.with(|drops| drops.set(0));
      let (client_end, server_end) = link(950, Plan::new());
      let mut client = H2Client::new(client_end);
      let connection = accept(&mut client, server_end).await;
      let state = ServeState::new(1, None);
      let addrs = Arc::new(Mutex::new(Vec::new()));
      let handler_addrs = Arc::clone(&addrs);
      let handler = move |exchange: Exchange<TokioNet>| {
        let addrs = Arc::clone(&handler_addrs);
        async move {
          AddressProbe { addrs }.await;
          let (_, responder) = exchange.into_parts();
          responder
            .respond(Response::new(StatusCode::OK).with_body("ok"))
            .await
            .unwrap();
        }
      };
      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let mut cx = Context::from_waker(Waker::noop());

      fn run_one<Fut: Future<Output = ()>>(
        client: &mut H2Client,
        mut server: Pin<&mut Fut>,
        cx: &mut Context<'_>,
      ) {
        let sid = get(client, "/burst");
        {
          let mut flush = pin!(client.flush());
          assert!(matches!(flush.as_mut().poll(cx), Poll::Ready(Ok(()))));
        }
        for _ in 0..16 {
          assert!(server.as_mut().poll(cx).is_pending());
          read_client(client);
          if client.stream(sid).is_some_and(|stream| stream.end_stream) {
            break;
          }
        }
        assert!(server.as_mut().poll(cx).is_pending());
        assert_eq!(client.stream(sid).unwrap().status(), Some("200"));
      }

      // As soon as the connection waits for its next request, the seat is dropped without
      // advancing the clock.
      run_one(&mut client, server.as_mut(), &mut cx);
      H2_SEAT_DROPS.with(|drops| {
        assert_eq!(
          drops.get(),
          1,
          "waiting connection must release its seat immediately without advancing a clock"
        );
      });

      // A subsequent request after waiting allocates a seat, completes, and drops it again when
      // returning to wait.
      run_one(&mut client, server.as_mut(), &mut cx);
      assert_eq!(addrs.lock().unwrap().len(), 2);
      H2_SEAT_DROPS.with(|drops| {
        assert_eq!(
          drops.get(),
          2,
          "second wait must release the newly allocated seat immediately"
        );
      });
    }

    #[tokio::test(start_paused = true)]
    async fn shared_connection_yields_after_ready_request_cap() {
      let (client_end, server_end) = link(949, Plan::new());
      let mut client = H2Client::new(client_end);
      const TOTAL: usize = 200;
      for _ in 0..TOTAL {
        get(&mut client, "/yield");
      }
      client.flush().await.unwrap();
      let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new())
        .unwrap()
        .with_h2(fulmar_h2::Options::server().with_max_concurrent_streams(256))
        .unwrap();
      let stream = NetStream::<TokioTcp>::boxed(server_end, ConnectInfo::new(None));
      let connection = options.accept_boxed(stream).await.unwrap();
      assert_eq!(connection.version(), Version::H2);

      let state = ServeState::new(1, None);
      let handled = Arc::new(AtomicUsize::new(0));
      let handled_h = Arc::clone(&handled);
      let handler = move |exchange: Exchange<TokioNet>| {
        let handled = Arc::clone(&handled_h);
        async move {
          handled.fetch_add(1, Ordering::SeqCst);
          let (_, resp) = exchange.into_parts();
          let _ = resp.respond(Response::new(StatusCode::OK)).await;
        }
      };

      let mut wait = pin!(state.wait_for(Phase::Stopping));
      let mut server = pin!(run_shared_connection(
        connection,
        handler,
        &state,
        wait.as_mut()
      ));
      let woken = CountingWaker::new();
      let waker = Waker::from(Arc::clone(&woken));
      let mut cx = Context::from_waker(&waker);

      assert!(
        server.as_mut().poll(&mut cx).is_pending(),
        "one poll of run_shared_connection must yield instead of draining all {TOTAL} requests"
      );
      let count = handled.load(Ordering::SeqCst);
      assert!(
        count > 0 && count <= 128,
        "run_shared_connection handled {count} requests in one poll (expected 1..=128)"
      );
      assert!(
        woken.count() >= 1,
        "yielding run_shared_connection must wake its waker"
      );
    }

    #[tokio::test(start_paused = true)]
    async fn shared_phase_drops_accept_and_excludes_h1_handler_frame() {
      let (client_end, server_end) = link(951, Plan::new());
      let mut client = H2Client::new(client_end);
      let sid = get(&mut client, "/ok");
      client.flush().await.unwrap();

      let state = ServeState::new(1, None);
      let accept_token = Arc::new(());
      let accept_token_in_fut = Arc::clone(&accept_token);
      let mut stream_opt = Some(NetStream::<TokioTcp>::boxed(
        server_end,
        ConnectInfo::new(None),
      ));
      let prep = poll_fn(move |_cx| {
        let _keep = &accept_token_in_fut;
        Poll::Ready(stream_opt.take().expect("stream"))
      });
      let options = ServerOptions::<TokioNet>::new(AcceptorOptions::new()).unwrap();

      let big_handler = |exchange: Exchange<TokioNet>| async move {
        let pad = [0u8; 4096];
        let (_, resp) = exchange.into_parts();
        resp
          .respond(Response::new(StatusCode::OK).with_body("ok"))
          .await
          .unwrap();
        let _ = std::hint::black_box(&pad);
      };

      let mut conn_task = run_connection(
        Incoming::PendingBoxed(Box::pin(prep)),
        options,
        big_handler,
        Arc::clone(&state),
      );
      let mut cx = Context::from_waker(Waker::noop());
      for _ in 0..16 {
        assert!(Pin::new(&mut conn_task).poll(&mut cx).is_pending());
        read_client(&mut client);
        if client.stream(sid).is_some_and(|s| s.end_stream) {
          break;
        }
      }
      assert_eq!(client.stream(sid).unwrap().status(), Some("200"));
      assert_eq!(
        Arc::strong_count(&accept_token),
        1,
        "accept phase and its captures must be dropped once the shared phase begins"
      );

      let (client_end2, server_end2) = link(952, Plan::new());
      let mut client2 = H2Client::new(client_end2);
      let connection = accept(&mut client2, server_end2).await;
      let shared_fut = run_shared_phase(connection, big_handler, Arc::clone(&state));
      assert!(
        std::mem::size_of_val(&shared_fut) < 1_500,
        "run_shared_phase must not carry accept or large H1 handler state (got {} B)",
        std::mem::size_of_val(&shared_fut)
      );
    }
  }
}
