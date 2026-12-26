//! Blocking pooled HTTP/1.1 client sharing preparation, retry rules, and decompression with the
//! async client.

use super::pool::{BlockingExclusive, BlockingHome, BlockingLease, BlockingPool, BlockingProtocol};
#[cfg(feature = "decompress")]
use crate::decode;
use crate::{
  options::{ClientConfig, ClientOptions},
  prepare, retry,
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
    // once before the first attempt.
    let prepared = prepare::prepare_request(
      &mut request,
      self.config.https_only,
      &self.config.default_fields,
      self.config.user_agent.as_deref(),
      self.config.decompress,
    )?;

    // Reject async channels or stream sources before touching the pool or resolving anything, and
    // snapshot known bodies for a single 417 retry when Expect: 100-continue is requested.
    let (head, body, options) = request.into_parts();
    let (body, expect_backup_body) = match body {
      SendBody::Known(known) => match known.into_parts() {
        BodyParts::Known { data, trailers } => {
          let backup = if options.expects_continue() && options.retries() {
            Some((data.clone(), trailers.clone()))
          } else {
            None
          };
          let rebuilt = match trailers {
            Some(trailers) => Body::full_with_trailers(data, trailers),
            None => Body::full(data),
          };
          (SendBody::Known(rebuilt), backup)
        }
        _ => {
          return Err(Error::new(
            ErrorKind::InvalidMessage,
            RetryClass::Unprocessed,
          ));
        }
      },
      reader @ SendBody::Reader(_, _) => (reader, None),
    };

    let mut expect_backup = expect_backup_body.map(|(data, trailers)| {
      let body = match trailers {
        Some(trailers) => Body::full_with_trailers(data, trailers),
        None => Body::full(data),
      };
      Box::new(
        Request::from_parts(head.clone(), body, options.clone())
          .with_expect_continue(false)
          .map_body(SendBody::Known),
      )
    });

    let mut request = Request::from_parts(head, body, options);

    // Start the `total` deadline across waiting, dialling, retrying, exchange, and body.
    let total_limit = request
      .options()
      .total_timeout()
      .or(self.config.total_timeout);
    let total = total_limit.and_then(|limit| Instant::now().checked_add(limit));

    let method = request.head().method().clone();
    let lane = request.options().lane();

    let mut want = Want::new().with_lane(lane);
    let mut attempt: u32 = 0;
    let mut first_class = RetryClass::Unprocessed;

    loop {
      let lease = self
        .pool
        .checkout(&prepared.origin, want, total)
        .map_err(|err| err.with_worse_class(first_class))?;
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
            want = Want::new().with_lane(lane);
            attempt = 1;
            continue;
          }

          #[cfg(feature = "decompress")]
          let response = if prepared.asked_decompress {
            decode::maybe_decode_blocking(response, method.as_str(), &self.config.limits, total)
          } else {
            response
          };
          #[cfg(not(feature = "decompress"))]
          let _ = (&method, prepared.asked_decompress);

          return Ok(response);
        }
        Err((err, mut returned)) => {
          let err = err.with_worse_class(first_class);
          let time_left = total.is_none_or(|deadline| Instant::now() < deadline);
          let options = returned.as_deref().map_or(&saved_options, Request::options);
          let next_want = retry::again(
            &err,
            Version::Http11,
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
            first_class = err.retry_class();
            request = *retry_req;
            want = retry_want;
            attempt = 1;
            continue;
          }
          return Err(err);
        }
      }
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
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming `"resolver"` if a custom async resolver was installed on
  /// `options.dial()`, or naming any other invalid timeout, pool limit, default field, or dial
  /// option.
  pub fn new(options: ClientOptions) -> Result<Self, OptionsError> {
    let (dial_options, pool_limits, limits, timeouts, config) = options.validate_and_split()?;
    let dialer = Dialer::new(dial_options)?;
    let protocol = BlockingHttp::new(dialer, limits, timeouts);
    let pool = BlockingPool::new(protocol, pool_limits, &timeouts);
    Ok(Self {
      inner: Arc::new(BlockingClientCore::new(pool, config)),
    })
  }

  /// Sends `request` synchronously and returns the response head together with a [`BodyReader`].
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
      .finish()
  }
}
