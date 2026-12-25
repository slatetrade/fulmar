#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![forbid(unsafe_code)]
#![deny(missing_docs)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![cfg_attr(docsrs, allow(unused_attributes))]
#![cfg_attr(
  not(test),
  deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::panic_in_result_fn,
    clippy::indexing_slicing,
    clippy::arithmetic_side_effects,
    clippy::unreachable,
    clippy::todo,
    clippy::unimplemented,
    clippy::string_slice
  )
)]

/// Blocking HTTP/1.1 client for programs without an async runtime.
#[cfg(feature = "blocking")]
#[cfg_attr(docsrs, doc(cfg(feature = "blocking")))]
pub mod blocking;
mod client;
#[cfg(feature = "decompress")]
mod decode;
mod http1;
mod options;
mod prepare;
mod redirect;
mod retry;
mod wire;

#[cfg(test)]
mod tests;

use agnostic_net::Net;
use client::Client;
use fulmar_net::{ClientPool, Dialer};
use http1::Http;
use std::{fmt, future::Future, sync::Arc};

#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
pub use fulmar_net::TlsClient;
pub use fulmar_net::{
  DialOptions, Family, Keepalive, ProxyOptions, Resolve, ServiceHint, SystemResolver, TcpOptions,
};
pub use fulmar_proto::{
  Body, BodyLength, BodyParts, BodyReceiver, BodySender, BodySource, Bytes, Closed, ConnectInfo,
  DirectRead, Error, ErrorKind, Field, Fields, InputEnd, InvalidField, InvalidFieldKind,
  InvalidRequest, InvalidRequestKind, Limit, Limits, Method, OptionsError, Origin, Phase, Repeated,
  Request, RequestBody, RequestHead, RequestOptions, Response, ResponseBody, ResponseHead,
  RetryClass, Scheme, SendError, StatusCode, Timeouts, TlsInfo, TlsVersion, Version, Wait,
  pool::{Lane, PoolLimits, PoolStats},
};
pub use options::ClientOptions;

/// A cloneable HTTP client backed by a shared connection pool.
///
/// Cloning is cheap (one `Arc`). Every clone shares the same connection pool, and all idle
/// connections close when the last clone is dropped.
pub struct ClientHandle<N: Net> {
  inner: Arc<Client<Http<N>>>,
}

impl<N: Net> Clone for ClientHandle<N> {
  fn clone(&self) -> Self {
    Self {
      inner: Arc::clone(&self.inner),
    }
  }
}

impl<N: Net> ClientHandle<N> {
  /// Creates a new client handle with the validated `options`.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] naming the invalid option if any timeout is zero,
  /// `max_connections_per_origin` or `max_connections` is 0, `urgent_reserve` leaves no place for
  /// normal requests, `max_expansion` is 0, `default_fields` contains a reserved request field, or
  /// the underlying dial options are invalid.
  pub fn new(options: ClientOptions) -> Result<Self, OptionsError> {
    let (dial_options, pool_limits, limits, timeouts, config) = options.validate_and_split()?;
    let dialer = Dialer::<N>::new(dial_options)?;
    let protocol = Http::new(dialer, limits, timeouts);
    let pool = ClientPool::new(protocol, pool_limits, &timeouts);
    Ok(Self {
      inner: Arc::new(Client::new(pool, config)),
    })
  }

  /// Sends `request` and resolves with the response's final head.
  ///
  /// Nothing is sent before the first poll. Dropping the future gives up on the request: if a
  /// connection had not yet started the exchange it returns to the pool, otherwise it closes.
  ///
  /// If a failure returns the request inside [`SendError`], any default fields, `User-Agent`, or
  /// `Accept-Encoding` added before the first attempt remain on it so a subsequent call does not
  /// duplicate them.
  ///
  /// # Errors
  ///
  /// Returns [`SendError`] carrying the failure [`Error`] (including its [`RetryClass`]) and the
  /// original [`Request`] whenever nothing of its body was consumed.
  pub fn send_request(
    &self,
    request: Request,
  ) -> impl Future<Output = Result<Response, SendError>> + Send {
    self.inner.send_request(request)
  }

  /// Returns a snapshot of connection-pool statistics across all origins.
  pub fn stats(&self) -> PoolStats {
    self.inner.stats()
  }
}

impl<N: Net> fmt::Debug for ClientHandle<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ClientHandle")
      .field("stats", &self.stats())
      .field("https_only", &self.inner.https_only())
      .field("decompress", &self.inner.decompress())
      .field("redirects", &self.inner.redirects())
      .finish()
  }
}

/// Type aliases bound to the `tokio` runtime.
#[cfg(feature = "tokio")]
#[cfg_attr(docsrs, doc(cfg(feature = "tokio")))]
pub mod tokio {
  /// HTTP client handle running on `tokio`.
  pub type ClientHandle = super::ClientHandle<agnostic_net::tokio::Net>;
}

/// Type aliases bound to the `smol` runtime.
#[cfg(feature = "smol")]
#[cfg_attr(docsrs, doc(cfg(feature = "smol")))]
pub mod smol {
  /// HTTP client handle running on `smol`.
  pub type ClientHandle = super::ClientHandle<agnostic_net::smol::Net>;
}
