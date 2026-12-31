//! Core pooled client logic generic over [`Wire`].

#[cfg(feature = "decompress")]
use crate::decode;
use crate::{
  early::{self, Went},
  options::ClientConfig,
  prepare::{self, PreparedRequest},
  redirect::{self, RedirectDecision},
  retry,
  wire::Wire,
};
use fulmar_net::{ClientPool, LazyTimer, Lease, Parking};
#[cfg(feature = "decompress")]
use fulmar_proto::Method;
use fulmar_proto::{
  Error, ErrorKind, Origin, Phase, Request, RequestOptions, Response, RetryClass, SendError,
  StatusCode, Version,
  pool::{PoolStats, Shared, Want},
};
use std::{
  future::{Future, poll_fn},
  pin::{Pin, pin},
  task::Poll,
  time::Instant,
};

/// Compact classification of a request method for `ResponseCodingPlan`, which only distinguishes
/// `HEAD` and `CONNECT` from all other methods.
#[cfg(feature = "decompress")]
#[derive(Clone, Copy)]
enum PlanMethod {
  Head,
  Connect,
  Other,
}

#[cfg(feature = "decompress")]
impl PlanMethod {
  fn from_method(method: &Method) -> Self {
    if *method == Method::HEAD {
      Self::Head
    } else if *method == Method::CONNECT {
      Self::Connect
    } else {
      Self::Other
    }
  }

  const fn as_str(self) -> &'static str {
    match self {
      Self::Head => "HEAD",
      Self::Connect => "CONNECT",
      Self::Other => "GET",
    }
  }
}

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

  /// Tells the protocol if a server does not serve a request over HTTP/3. It is called before the
  /// request goes anywhere else, and before its caller hears of it.
  fn note_other_version(&self, to: &Origin, over: Version, error: &Error) {
    if over == Version::H3 && error.kind() == ErrorKind::OtherVersion {
      self.pool.protocol().other_version(to);
    }
  }

  /// Validates, prepares, executes, retries once per hop when safe, follows configured redirects,
  /// and optionally decodes the final response.
  pub(crate) async fn send_request(&self, mut request: Request) -> Result<Response, SendError> {
    // Validate the request and append missing default fields, User-Agent, and Accept-Encoding
    // once before the first attempt so dropped secrets are never re-added on later hops.
    let prepared = match prepare::prepare_request(
      &mut request,
      self.config.https_only,
      &self.config.default_fields,
      self.config.user_agent.as_deref(),
      self.config.decompress,
    ) {
      Ok(prepared) => prepared,
      Err(err) => return Err(finish_send_err(err, Some(Box::new(request)), false)),
    };

    // Start the `total` deadline across waiting, dialling, retrying, redirects, exchange, and body.
    let total = request
      .options()
      .total_timeout()
      .or(self.config.total_timeout)
      .and_then(|limit| LazyTimer::<P::Runtime>::now().checked_add(limit));

    if self.config.redirects > 0 {
      return self.send_with_redirects(prepared, total, request).await;
    }

    #[cfg(feature = "decompress")]
    let method_kind = PlanMethod::from_method(request.head().method());
    let lane = request.options().lane();

    // Keep a copy for a single 417 retry when the request expects 100-continue with a known body
    // and automatic retries are enabled.
    let expect_backup = if request.options().expects_continue() && request.options().retries() {
      request.try_clone().map(Box::new)
    } else {
      None
    };

    // Check out a connection bounded by `total`. A request that may arrive twice goes ahead of it.
    let want = Want::new().with_lane(lane);
    let said = if early::may_go(&request) && prepared.origin.is_tls() {
      let versions = self.config.versions.as_slice();
      let send = early::send(&self.pool, versions, &prepared.origin, want, total, request);
      match Box::pin(send).await {
        Went::Nowhere(said, back) => {
          request = back;
          said
        }
        Went::Over(Ok(response)) => {
          #[cfg(feature = "decompress")]
          let response = if prepared.asked_decompress {
            decode::maybe_decode(
              response,
              method_kind.as_str(),
              &self.config.limits,
              total,
              LazyTimer::<P::Runtime>::now,
            )
          } else {
            response
          };
          return Ok(response);
        }
        Went::Over(Err(send_err)) => {
          let (err, returned) = send_err.into_parts();
          return Err(finish_send_err(err, returned, prepared.asked_decompress));
        }
      }
    } else {
      checkout_with_total(&self.pool, &prepared.origin, want, total).await
    };
    let lease = match said {
      Ok(lease) => lease,
      Err(err) => {
        return Err(finish_send_err(
          err,
          Some(Box::new(request)),
          prepared.asked_decompress,
        ));
      }
    };

    // Record the lease's version and reuse flag before handing ownership to the exchange.
    let (version, reused) = lease_meta(&lease);
    let outcome = P::exchange(lease, request, total).await;

    let (retry_req, retry_want, first_class) = match outcome {
      Ok(response) => {
        if let Some(retry_req) = maybe_retry_417::<P>(&response, total, expect_backup) {
          drop(response);
          (
            retry_req,
            Want::new().with_lane(lane),
            RetryClass::Unprocessed,
          )
        } else {
          #[cfg(feature = "decompress")]
          let response = if prepared.asked_decompress {
            decode::maybe_decode(
              response,
              method_kind.as_str(),
              &self.config.limits,
              total,
              LazyTimer::<P::Runtime>::now,
            )
          } else {
            response
          };
          #[cfg(not(feature = "decompress"))]
          let _ = prepared.asked_decompress;
          return Ok(response);
        }
      }
      Err(send_err) => {
        self.note_other_version(&prepared.origin, version, send_err.error());
        let first_class = send_err.error().retry_class();
        match decide_retry::<P>(
          send_err,
          version,
          self.config.versions.as_slice(),
          reused,
          total,
        ) {
          Ok((retry_req, retry_want)) => (retry_req, retry_want, first_class),
          Err(send_err) => {
            let (err, returned) = send_err.into_parts();
            return Err(finish_send_err(err, returned, prepared.asked_decompress));
          }
        }
      }
    };

    self
      .send_retry(
        prepared,
        #[cfg(feature = "decompress")]
        method_kind,
        total,
        retry_want,
        retry_req,
        first_class,
      )
      .await
  }

  /// Executes a request with automatic redirect following in a boxed future so redirect loop state
  /// never inflates the common-path `send_request` future when `redirects == 0`.
  #[inline(never)]
  fn send_with_redirects<'a>(
    &'a self,
    prepared: PreparedRequest,
    total: Option<Instant>,
    mut request: Request,
  ) -> Pin<Box<dyn Future<Output = Result<Response, SendError>> + Send + 'a>> {
    Box::pin(async move {
      let PreparedRequest {
        mut origin,
        asked_decompress,
      } = prepared;
      let mut followed: u32 = 0;
      let mut last_uri: Option<String> = None;
      let mut worst_class = RetryClass::Unprocessed;

      loop {
        #[cfg(feature = "decompress")]
        let method_kind = PlanMethod::from_method(request.head().method());
        let lane = request.options().lane();

        let mut redirect_backup = Box::new(redirect::snapshot_async(&request, &origin));

        // Keep a copy for a single 417 retry when the request expects 100-continue with a known
        // body and automatic retries are enabled.
        let mut expect_backup =
          if request.options().expects_continue() && request.options().retries() {
            request.try_clone().map(Box::new)
          } else {
            None
          };

        let mut want = Want::new().with_lane(lane);
        let mut attempt: u32 = 0;

        let response = loop {
          let lease = match checkout_with_total(&self.pool, &origin, want, total).await {
            Ok(lease) => lease,
            Err(err) => {
              let err = err.with_worse_class(worst_class);
              let returned = (followed == 0).then(|| Box::new(request));
              return Err(finish_send_err(err, returned, asked_decompress));
            }
          };

          let (version, reused) = lease_meta(&lease);
          match P::exchange(lease, request, total).await {
            Ok(response) => {
              if attempt == 0
                && let Some(retry_req) =
                  maybe_retry_417::<P>(&response, total, expect_backup.take())
              {
                drop(response);
                request = *retry_req;
                redirect_backup.options = request.options().clone();
                want = Want::new().with_lane(lane);
                attempt = 1;
                continue;
              }
              break response;
            }
            Err(send_err) => {
              self.note_other_version(&origin, version, send_err.error());
              let send_err = if attempt == 0 {
                let err_class = send_err.error().retry_class();
                match decide_retry::<P>(
                  send_err,
                  version,
                  self.config.versions.as_slice(),
                  reused,
                  total,
                ) {
                  Ok((retry_req, retry_want)) => {
                    worst_class = worse_class(worst_class, err_class);
                    request = *retry_req;
                    want = retry_want;
                    attempt = 1;
                    continue;
                  }
                  Err(send_err) => send_err,
                }
              } else {
                send_err
              };
              let (err, returned) = send_err.into_parts();
              let err = err.with_worse_class(worst_class);
              let returned = if followed == 0 { returned } else { None };
              return Err(finish_send_err(err, returned, asked_decompress));
            }
          }
        };

        let response =
          match redirect::decide(*redirect_backup, response, followed, self.config.redirects) {
            RedirectDecision::Return(response) => response,
            RedirectDecision::Follow(next) => {
              request = next.request;
              origin = next.origin;
              last_uri = Some(next.uri);
              if next.rewrote_to_get {
                worst_class = RetryClass::Unknown;
              }
              followed = followed.saturating_add(1);
              continue;
            }
            RedirectDecision::Fail(err) => {
              return Err(SendError::new(err.with_worse_class(worst_class), None));
            }
          };

        #[cfg(feature = "decompress")]
        let response = if asked_decompress {
          decode::maybe_decode(
            response,
            method_kind.as_str(),
            &self.config.limits,
            total,
            LazyTimer::<P::Runtime>::now,
          )
        } else {
          response
        };
        #[cfg(not(feature = "decompress"))]
        let _ = asked_decompress;

        return Ok(match last_uri {
          Some(uri) => response.with_redirected_to(uri),
          None => response,
        });
      }
    })
  }

  /// Executes the single allowed retry attempt in a boxed future so retry state never inflates
  /// the common-path `send_request` future.
  #[inline(never)]
  fn send_retry<'a>(
    &'a self,
    prepared: PreparedRequest,
    #[cfg(feature = "decompress")] method_kind: PlanMethod,
    total: Option<Instant>,
    want: Want,
    request: Box<Request>,
    first_class: RetryClass,
  ) -> Pin<Box<dyn Future<Output = Result<Response, SendError>> + Send + 'a>> {
    Box::pin(async move {
      let lease = match checkout_with_total(&self.pool, &prepared.origin, want, total).await {
        Ok(lease) => lease,
        Err(err) => {
          return Err(finish_send_err(
            err.with_worse_class(first_class),
            Some(request),
            prepared.asked_decompress,
          ));
        }
      };
      let (version, _) = lease_meta(&lease);
      let response = match P::exchange(lease, *request, total).await {
        Ok(response) => response,
        Err(send_err) => {
          self.note_other_version(&prepared.origin, version, send_err.error());
          let (err, returned) = send_err.into_parts();
          return Err(finish_send_err(
            err.with_worse_class(first_class),
            returned,
            prepared.asked_decompress,
          ));
        }
      };
      #[cfg(feature = "decompress")]
      let response = if prepared.asked_decompress {
        decode::maybe_decode(
          response,
          method_kind.as_str(),
          &self.config.limits,
          total,
          LazyTimer::<P::Runtime>::now,
        )
      } else {
        response
      };
      #[cfg(not(feature = "decompress"))]
      let _ = prepared.asked_decompress;
      Ok(response)
    })
  }
}

/// Cleans internal client state off a returned request before surfacing [`SendError`] to the
/// caller: clears `after_refusal` and strips an auto-inserted `accept-encoding` header so
/// resubmitting the returned request still performs automatic decompression.
fn finish_send_err(
  err: Error,
  mut returned: Option<Box<Request>>,
  strip_accept_encoding: bool,
) -> SendError {
  if let Some(req) = returned.as_deref_mut() {
    req.options_mut().set_after_refusal(false);
    if strip_accept_encoding {
      let _ = req.head_mut().fields_mut().remove("accept-encoding");
    }
  }
  SendError::new(err, returned)
}

/// Returns the stripped retry request for a first-attempt `417 Expectation Failed` when a copy was
/// saved (meaning the request expected `100-continue` with retries enabled) and time remains.
fn maybe_retry_417<P: Wire>(
  response: &Response,
  total: Option<Instant>,
  expect_backup: Option<Box<Request>>,
) -> Option<Box<Request>> {
  if response.status() == StatusCode::EXPECTATION_FAILED
    && total.is_none_or(|deadline| LazyTimer::<P::Runtime>::now() < deadline)
    && let Some(copy) = expect_backup
  {
    Some(Box::new((*copy).with_expect_continue(false)))
  } else {
    None
  }
}

/// Returns the more cautious of two [`RetryClass`] values (`Unprocessed < IdleClosed < Unknown`).
pub(crate) const fn worse_class(a: RetryClass, b: RetryClass) -> RetryClass {
  match (a, b) {
    (RetryClass::Unknown, _) | (_, RetryClass::Unknown) => RetryClass::Unknown,
    (RetryClass::IdleClosed, _) | (_, RetryClass::IdleClosed) => RetryClass::IdleClosed,
    (RetryClass::Unprocessed, RetryClass::Unprocessed) => RetryClass::Unprocessed,
  }
}

/// Consults the single retry decision function after the first attempt fails.
fn decide_retry<P: Wire>(
  send_err: SendError,
  version: Version,
  versions: &[Version],
  reused: bool,
  total: Option<Instant>,
) -> Result<(Box<Request>, Want), SendError> {
  let (err, mut returned) = send_err.into_parts();
  let time_left = total.is_none_or(|deadline| LazyTimer::<P::Runtime>::now() < deadline);
  let default_options = RequestOptions::default();
  let options = returned
    .as_deref()
    .map_or(&default_options, Request::options);
  let next_want = retry::again(retry::Attempt {
    error: &err,
    version,
    versions,
    reused,
    options,
    came_back: returned.is_some(),
    attempt: 0,
    time_left,
  });
  if let Some(retry_want) = next_want
    && let Some(mut retry_req) = returned.take()
  {
    if retry::is_stream_refusal(&err) {
      retry_req.options_mut().set_after_refusal(true);
    }
    return Ok((retry_req, retry_want));
  }
  Err(SendError::new(err, returned))
}

/// Extracts `(version, reused)` from `lease` before moving it into [`Wire::exchange`].
fn lease_meta<P: Wire>(lease: &Lease<P>) -> (Version, bool) {
  match lease {
    Lease::Exclusive { home, .. } => (Version::Http11, home.is_reused()),
    Lease::Shared { connection, reused } => (connection.version(), *reused),
  }
}

/// Runs [`ClientPool::checkout`] alongside a [`LazyTimer`] enforcing `total`, for no version above
/// [`Wire::highest`].
///
/// If `total` expires before a lease is acquired, the checkout future is dropped and
/// `Timeout(Total)` with [`RetryClass::Unprocessed`] is returned.
pub(crate) async fn checkout_with_total<P: Wire>(
  pool: &ClientPool<P::Runtime, P>,
  origin: &Origin,
  want: Want,
  total: Option<Instant>,
) -> Result<Lease<P>, Error> {
  let at_most = want.at_most().min(pool.protocol().highest(origin));
  let want = want.with_at_most(at_most);
  let mut checkout = pin!(pool.checkout(origin, want));
  let mut timer = LazyTimer::<P::Runtime>::new();
  poll_fn(|cx| {
    if let Some(deadline) = total {
      let now = LazyTimer::<P::Runtime>::now();
      if now >= deadline {
        return Poll::Ready(Err(Error::new(
          ErrorKind::Timeout(Phase::Total),
          RetryClass::Unprocessed,
        )));
      }
    }
    if let Poll::Ready(res) = checkout.as_mut().poll(cx) {
      return Poll::Ready(res);
    }
    if let Some(deadline) = total {
      let now = LazyTimer::<P::Runtime>::now();
      if timer.poll(cx, now, Some(deadline)).is_ready() {
        return Poll::Ready(Err(Error::new(
          ErrorKind::Timeout(Phase::Total),
          RetryClass::Unprocessed,
        )));
      }
    }
    Poll::Pending
  })
  .await
}
