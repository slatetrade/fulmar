//! Core pooled client logic generic over [`Wire`].

#[cfg(feature = "decompress")]
use crate::decode;
use crate::{
  options::ClientConfig,
  prepare,
  redirect::{self, RedirectDecision},
  retry,
  wire::Wire,
};
use fulmar_net::{ClientPool, LazyTimer, Lease, Parking};
use fulmar_proto::{
  Error, ErrorKind, Origin, Phase, Request, Response, RetryClass, SendError, StatusCode, Version,
  pool::{PoolStats, Shared, Want},
};
use std::{
  future::{Future, poll_fn},
  pin::pin,
  task::Poll,
  time::Instant,
};

/// Pooled HTTP client state held behind `Arc` inside [`ClientHandle`](crate::ClientHandle).
pub(crate) struct Client<P: Wire> {
  pool: ClientPool<P::Runtime, P>,
  config: ClientConfig,
}

impl<P: Wire> Client<P> {
  /// Creates a client over `pool` and validated `config`.
  pub(crate) const fn new(pool: ClientPool<P::Runtime, P>, config: ClientConfig) -> Self {
    Self { pool, config }
  }

  /// Snapshot of connection-pool statistics across all origins.
  pub(crate) fn stats(&self) -> PoolStats {
    self.pool.stats()
  }

  /// Whether `https_only` is enabled on this client (for redacted `Debug`).
  pub(crate) const fn https_only(&self) -> bool {
    self.config.https_only
  }

  /// Whether automatic decompression is enabled on this client (for redacted `Debug`).
  pub(crate) const fn decompress(&self) -> bool {
    self.config.decompress
  }

  /// Maximum number of redirects followed automatically (for redacted `Debug`).
  pub(crate) const fn redirects(&self) -> u32 {
    self.config.redirects
  }

  /// Validates, prepares, executes, retries once per hop when safe, follows configured redirects,
  /// and optionally decodes the final response.
  pub(crate) async fn send_request(&self, mut request: Request) -> Result<Response, SendError> {
    // Validate the request and append missing default fields, User-Agent, and Accept-Encoding
    // once before the first hop so dropped secrets are never re-added on later hops.
    let prepare::PreparedRequest {
      mut origin,
      asked_decompress,
    } = match prepare::prepare_request(
      &mut request,
      self.config.https_only,
      &self.config.default_fields,
      self.config.user_agent.as_deref(),
      self.config.decompress,
    ) {
      Ok(prepared) => prepared,
      Err(err) => return Err(SendError::new(err, Some(Box::new(request)))),
    };

    // Start the `total` deadline across the entire chain: waiting, dialling, retrying, redirects,
    // exchanges, and the final response body.
    let total_limit = request
      .options()
      .total_timeout()
      .or(self.config.total_timeout);
    let total = total_limit.and_then(|limit| LazyTimer::<P::Runtime>::now().checked_add(limit));

    let mut followed: u32 = 0;
    let mut last_uri: Option<String> = None;

    loop {
      let hop_method = request.head().method().clone();
      let lane = request.options().lane();

      // Snapshot the hop before sending when redirects are enabled; `redirects == 0` copies
      // nothing and allocates nothing.
      let mut redirect_backup = if self.config.redirects > 0 {
        Some(Box::new(redirect::snapshot_async(&request, &origin)))
      } else {
        None
      };

      // Keep a copy for a single 417 retry when the request expects 100-continue with a known body
      // and automatic retries are enabled.
      let mut expect_backup = if request.options().expects_continue() && request.options().retries()
      {
        request.try_clone().map(Box::new)
      } else {
        None
      };

      let mut want = Want::new().with_lane(lane);
      let mut attempt: u32 = 0;

      let response = loop {
        // Check out a connection bounded by `total`.
        let lease = match checkout_with_total(&self.pool, &origin, want, total).await {
          Ok(lease) => lease,
          Err(err) => {
            let returned = (followed == 0).then(|| Box::new(request));
            return Err(SendError::new(err, returned));
          }
        };

        // Record the lease's version and reuse flag before handing ownership to the exchange.
        let (version, reused) = lease_meta(&lease);
        let saved_options = request.options().clone();
        match P::exchange(lease, request, total).await {
          Ok(response) => {
            // A 417 to a request that expected 100-continue repeats once without the expectation if
            // a copy exists, retries are enabled, nothing was repeated yet, and time remains.
            if response.status() == StatusCode::EXPECTATION_FAILED
              && saved_options.expects_continue()
              && saved_options.retries()
              && attempt == 0
              && total.is_none_or(|deadline| LazyTimer::<P::Runtime>::now() < deadline)
              && let Some(copy) = expect_backup.take()
            {
              drop(response);
              request = (*copy).with_expect_continue(false);
              if let Some(saved) = redirect_backup.as_deref_mut() {
                saved.options = request.options().clone();
              }
              want = Want::new().with_lane(lane);
              attempt = 1;
              continue;
            }
            break response;
          }
          Err(send_err) => {
            // Consult the single retry decision function before repeating.
            let (err, mut returned) = send_err.into_parts();
            let time_left = total.is_none_or(|deadline| LazyTimer::<P::Runtime>::now() < deadline);
            let options = returned.as_deref().map_or(&saved_options, Request::options);
            let next_want = retry::again(
              &err,
              version,
              reused,
              options,
              returned.is_some(),
              attempt,
              time_left,
            );
            if let Some(retry_want) = next_want
              && let Some(mut retry_req) = returned.take()
            {
              if retry::is_stream_refusal(&err) {
                retry_req.options_mut().set_after_refusal(true);
              }
              request = *retry_req;
              want = retry_want;
              attempt = 1;
              continue;
            }
            let returned = if followed == 0 { returned } else { None };
            return Err(SendError::new(err, returned));
          }
        }
      };

      let response = if let Some(saved) = redirect_backup {
        match redirect::decide(*saved, response, followed, self.config.redirects) {
          RedirectDecision::Return(response) => response,
          RedirectDecision::Follow(next) => {
            request = next.request;
            origin = next.origin;
            last_uri = Some(next.uri);
            followed = followed.saturating_add(1);
            continue;
          }
          RedirectDecision::Fail(err) => return Err(SendError::new(err, None)),
        }
      } else {
        response
      };

      // Decode the response body when the client itself requested content codings in the first hop.
      #[cfg(feature = "decompress")]
      let response = if asked_decompress {
        decode::maybe_decode(response, &hop_method, &self.config.limits)
      } else {
        response
      };
      #[cfg(not(feature = "decompress"))]
      let _ = (&hop_method, asked_decompress);

      return Ok(match last_uri {
        Some(uri) => response.with_redirected_to(uri),
        None => response,
      });
    }
  }
}

/// Extracts `(version, reused)` from `lease` before moving it into [`Wire::exchange`].
fn lease_meta<P: Wire>(lease: &Lease<P>) -> (Version, bool) {
  match lease {
    Lease::Exclusive { home, .. } => (Version::Http11, home.is_reused()),
    Lease::Shared { connection, reused } => (connection.version(), *reused),
  }
}

/// Runs [`ClientPool::checkout`] alongside a [`LazyTimer`] enforcing `total`.
///
/// If `total` expires before a lease is acquired, the checkout future is dropped and
/// `Timeout(Total)` with [`RetryClass::Unprocessed`] is returned.
async fn checkout_with_total<P: Wire>(
  pool: &ClientPool<P::Runtime, P>,
  origin: &Origin,
  want: Want,
  total: Option<Instant>,
) -> Result<Lease<P>, Error> {
  let Some(deadline) = total else {
    return pool.checkout(origin, want).await;
  };
  let mut checkout = pin!(pool.checkout(origin, want));
  let mut timer = LazyTimer::<P::Runtime>::new();
  poll_fn(|cx| {
    let now = LazyTimer::<P::Runtime>::now();
    if now >= deadline {
      return Poll::Ready(Err(Error::new(
        ErrorKind::Timeout(Phase::Total),
        RetryClass::Unprocessed,
      )));
    }
    if let Poll::Ready(res) = checkout.as_mut().poll(cx) {
      return Poll::Ready(res);
    }
    let now = LazyTimer::<P::Runtime>::now();
    if timer.poll(cx, now, Some(deadline)).is_ready() {
      return Poll::Ready(Err(Error::new(
        ErrorKind::Timeout(Phase::Total),
        RetryClass::Unprocessed,
      )));
    }
    Poll::Pending
  })
  .await
}
