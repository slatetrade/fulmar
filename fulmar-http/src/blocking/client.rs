//! Blocking pooled HTTP/1.1 client sharing preparation, retry rules, and decompression with the
//! async client.

use super::pool::{BlockingExclusive, BlockingHome, BlockingLease, BlockingPool, BlockingProtocol};
#[cfg(feature = "decompress")]
use crate::decode;
use crate::{
  client::worse_class,
  options::{ClientConfig, ClientOptions},
  prepare,
  redirect::{self, RedirectDecision},
  retry,
};
use fulmar_h1::{
  ClientOptions as H1ClientOptions,
  blocking::{BodyReader, H1Connection, SendBody},
};
use fulmar_net::{Parking, blocking::Dialer};
use fulmar_proto::{
  Body, BodyParts, Error, ErrorKind, Limits, OptionsError, Origin, Request, Response, RetryClass,
  StatusCode, Timeouts, Version,
  pool::{PoolStats, Want},
};
use std::{fmt, sync::Arc, time::Instant};

impl<H: Send + 'static> BlockingExclusive for H1Connection<H> {
  fn is_spoiled(&mut self) -> bool {
    H1Connection::is_spoiled(self)
  }
}

/// Blocking HTTP/1.1 protocol adapter over [`fulmar_net::blocking::Dialer`] and
/// [`fulmar_h1::blocking::H1Connection`].
pub(super) struct BlockingHttp {
  dialer: Dialer,
  connection: H1ClientOptions,
}

impl BlockingHttp {
  fn new(dialer: Dialer, limits: Limits, timeouts: Timeouts) -> Self {
    let connection = H1ClientOptions::new()
      .with_limits(limits)
      .with_timeouts(timeouts);
    Self { dialer, connection }
  }
}

impl BlockingProtocol for BlockingHttp {
  type Exclusive = H1Connection<BlockingHome<Self>>;

  fn connect(&self, to: &Origin, until: Option<Instant>) -> Result<Self::Exclusive, Error> {
    if let Some(forward) = self.dialer.dial_forward(to, until)? {
      let (stream, authorization) = forward.into_parts();
      let connection = self.connection.clone().with_forward_proxy(authorization);
      return Ok(H1Connection::new(stream, &connection));
    }
    let stream = self.dialer.dial(to, &[Version::Http11], until)?;
    Ok(H1Connection::new(stream, &self.connection))
  }
}

/// Result of one blocking HTTP/1.1 exchange attempt, returning the request when it can still be
/// retried.
pub(super) type SendOutcome = Result<Response<BodyReader>, (Error, Option<Box<Request<SendBody>>>)>;

/// Private exchange seam so unit tests can drive [`BlockingClientCore`] with scripted transports.
pub(super) trait BlockingWire: BlockingProtocol + Sized {
  fn exchange(
    lease: BlockingLease<Self>,
    request: Request<SendBody>,
    total: Option<Instant>,
  ) -> SendOutcome;
}

impl BlockingWire for BlockingHttp {
  fn exchange(
    lease: BlockingLease<Self>,
    request: Request<SendBody>,
    total: Option<Instant>,
  ) -> SendOutcome {
    lease.connection.send_request(lease.home, request, total)
  }
}

/// Shared interior behind [`Client`]'s `Arc`.
pub(super) struct BlockingClientCore<P: BlockingWire> {
  pool: BlockingPool<P>,
  config: ClientConfig,
}

impl<P: BlockingWire> BlockingClientCore<P> {
  pub(super) const fn new(pool: BlockingPool<P>, config: ClientConfig) -> Self {
    Self { pool, config }
  }

  pub(super) fn stats(&self) -> PoolStats {
    self.pool.stats()
  }

  pub(super) fn send_request<B: Into<SendBody>>(
    &self,
    request: Request<B>,
  ) -> Result<Response<BodyReader>, Error> {
    let mut request = request.map_body(Into::into);

    // Validate the request and append missing default fields, User-Agent, and Accept-Encoding
    // once before the first hop so dropped secrets are never re-added on later hops.
    let prepare::PreparedRequest {
      mut origin,
      asked_decompress,
    } = prepare::prepare_request(
      &mut request,
      self.config.https_only,
      &self.config.default_fields,
      self.config.user_agent.as_deref(),
      self.config.decompress,
    )?;

    // Reject async channels or stream sources before touching the pool or resolving anything.
    let (head, body, options) = request.into_parts();
    let body = match body {
      SendBody::Known(known) => match known.into_parts() {
        BodyParts::Known { data, trailers } => {
          let rebuilt = match trailers {
            Some(trailers) => Body::full_with_trailers(data, trailers),
            None => Body::full(data),
          };
          SendBody::Known(rebuilt)
        }
        _ => {
          return Err(Error::new(
            ErrorKind::InvalidMessage,
            RetryClass::Unprocessed,
          ));
        }
      },
      reader @ SendBody::Reader(_, _) => reader,
    };
    let mut request = Request::from_parts(head, body, options);

    // Start the `total` deadline across the entire chain: waiting, dialling, retrying, redirects,
    // exchanges, and the final response body.
    let total_limit = request
      .options()
      .total_timeout()
      .or(self.config.total_timeout);
    let total = total_limit.and_then(|limit| Instant::now().checked_add(limit));

    let mut followed: u32 = 0;
    let mut last_uri: Option<String> = None;
    let mut worst_class = RetryClass::Unprocessed;

    loop {
      let hop_method = request.head().method().clone();
      let lane = request.options().lane();

      // Snapshot the hop before sending when redirects are enabled; `redirects == 0` copies
      // nothing and allocates nothing.
      let mut redirect_backup = if self.config.redirects > 0 {
        Some(redirect::snapshot_blocking(&mut request, &origin))
      } else {
        None
      };

      // Snapshot non-empty known bodies for a single 417 retry when Expect: 100-continue is
      // requested (RFC 9110 §10.1.1 sends Expect only with content).
      let mut expect_backup = if request.options().expects_continue()
        && request.options().retries()
        && matches!(request.body(), SendBody::Known(body) if !body.is_end())
      {
        redirect::clone_send_body(request.body_mut()).map(|cloned_body| {
          Box::new(
            Request::from_parts(
              request.head().clone(),
              Body::empty(),
              request.options().clone(),
            )
            .with_expect_continue(false)
            .map_body(|_| cloned_body),
          )
        })
      } else {
        None
      };

      let mut want = Want::new().with_lane(lane);
      let mut attempt: u32 = 0;

      let response = loop {
        let lease = match self.pool.checkout(&origin, want, total) {
          Ok(lease) => lease,
          Err(err) => return Err(err.with_worse_class(worst_class)),
        };
        let reused = lease.home.is_reused();
        let saved_options = request.options().clone();

        match P::exchange(lease, request, total) {
          Ok(response) => {
            if response.status() == StatusCode::EXPECTATION_FAILED
              && saved_options.expects_continue()
              && saved_options.retries()
              && attempt == 0
              && total.is_none_or(|deadline| Instant::now() < deadline)
              && let Some(copy) = expect_backup.take()
            {
              drop(response);
              request = *copy;
              if let Some(saved) = redirect_backup.as_mut() {
                saved.options = request.options().clone();
              }
              want = Want::new().with_lane(lane);
              attempt = 1;
              continue;
            }
            break response;
          }
          Err((err, mut returned)) => {
            let time_left = total.is_none_or(|deadline| Instant::now() < deadline);
            let options = returned.as_deref().map_or(&saved_options, Request::options);
            let next_want = retry::again(retry::Attempt {
              error: &err,
              version: Version::Http11,
              versions: &[Version::Http11],
              reused,
              options,
              came_back: returned.is_some(),
              attempt,
              time_left,
            });
            if let Some(retry_want) = next_want
              && let Some(mut retry_req) = returned.take()
            {
              worst_class = worse_class(worst_class, err.retry_class());
              if retry::is_stream_refusal(&err) {
                retry_req.options_mut().set_after_refusal(true);
              }
              request = *retry_req;
              want = retry_want;
              attempt = 1;
              continue;
            }
            return Err(err.with_worse_class(worst_class));
          }
        }
      };

      let response = if let Some(saved) = redirect_backup {
        match redirect::decide(saved, response, followed, self.config.redirects) {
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
          RedirectDecision::Fail(err) => return Err(err.with_worse_class(worst_class)),
        }
      } else {
        response
      };

      #[cfg(feature = "decompress")]
      let response = if asked_decompress {
        decode::maybe_decode_blocking(response, hop_method.as_str(), &self.config.limits, total)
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

/// Cloneable, thread-safe blocking HTTP/1.1 client backed by a shared connection pool.
///
/// Any number of threads may clone and use one `Client` concurrently without an async runtime.
///
/// No background thread runs for idle expiration: checkouts sweep expired idle connections across
/// all origins at most once a second. A client that is not used therefore keeps its idle
/// connections open until the last clone is dropped.
///
/// When sending a [`SendBody::Reader`], the reader is pulled outside all pool locks in 16 KiB
/// pieces; no timeout covers how long `Read::read` itself blocks on the caller's reader.
pub struct Client {
  inner: Arc<BlockingClientCore<BlockingHttp>>,
}

impl Clone for Client {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
    }
  }
}

impl Client {
  /// Creates a blocking client with the validated `options`.
  ///
  /// The blocking client speaks HTTP/1.1 alone. When the `h2` feature is enabled, `versions` must
  /// include [`Version::Http11`], and HTTP/2 options are ignored.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming `"resolver"` if a custom async resolver was installed on
  /// `options.dial()`, `"versions"` if HTTP/1.1 is not allowed, or any other invalid timeout, pool
  /// limit, default field, or dial option.
  pub fn new(options: ClientOptions) -> Result<Self, OptionsError> {
    let split = options.validate_and_split()?;
    #[cfg(feature = "h2")]
    if !split.config.versions.contains(Version::Http11) {
      return Err(OptionsError::new("versions"));
    }
    let dialer = Dialer::new(split.dial)?;
    let protocol = BlockingHttp::new(dialer, split.limits, split.timeouts);
    let pool = BlockingPool::new(protocol, split.pool, &split.timeouts);
    Ok(Self {
      inner: Arc::new(BlockingClientCore::new(pool, split.config)),
    })
  }

  /// Sends `request` synchronously and returns the response head together with a [`BodyReader`].
  ///
  /// A final response can come before the request is completely sent. With `Connection: close` it
  /// discards the remaining request body at once. Otherwise the upload goes on while the response
  /// body is read, and what is left at its end is discarded. Neither is an error, and the server may
  /// have only a part of the request body.
  ///
  /// Accepts the async client's requests directly (`Request<Body>`) as well as `Request<SendBody>`:
  ///
  /// ```no_run
  /// use fulmar_http::{BodyLength, ClientOptions, Request, blocking::{Client, SendBody}};
  /// use std::io::Cursor;
  ///
  /// # fn run() -> Result<(), Box<dyn std::error::Error>> {
  /// let client = Client::new(ClientOptions::new())?;
  /// let _resp = client.send_request(Request::post("http://127.0.0.1:8080/items")?.with_body("hi"))?;
  ///
  /// let reader = Box::new(Cursor::new(b"streamed".to_vec()));
  /// let req = Request::post("http://127.0.0.1:8080/upload")?
  ///   .map_body(|_| SendBody::Reader(reader, BodyLength::Exact(8)));
  /// let _resp = client.send_request(req)?;
  /// # Ok(())
  /// # }
  /// ```
  pub fn send_request<B: Into<SendBody>>(
    &self,
    request: Request<B>,
  ) -> Result<Response<BodyReader>, Error> {
    self.inner.send_request(request)
  }

  /// Returns a snapshot of connection-pool statistics across all origins.
  pub fn stats(&self) -> PoolStats {
    self.inner.stats()
  }
}

impl fmt::Debug for Client {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Client")
      .field("stats", &self.stats())
      .field("https_only", &self.inner.config.https_only)
      .field("decompress", &self.inner.config.decompress)
      .field("redirects", &self.inner.config.redirects)
      .finish()
  }
}
