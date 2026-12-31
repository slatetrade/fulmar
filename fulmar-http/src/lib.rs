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
/// HTTP/2-specific options, keepalive settings, scheduling, and TCP defaults.
#[cfg(feature = "h2")]
#[cfg_attr(docsrs, doc(cfg(feature = "h2")))]
pub mod h2 {
  pub use fulmar_h2::{KeepAlive, Options, Scheduling, tcp_options};
}
/// HTTP/3-specific options of a client, for [`ClientOptions::with_h3`].
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
)]
pub mod h3 {
  pub use fulmar_h3::{ClientOptions, Limits};
}
mod client;
#[cfg(feature = "decompress")]
mod decode;
mod http1;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
mod http3;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
mod known;
mod options;
mod prepare;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
mod race;
mod redirect;
mod retry;
mod server;
mod wire;

#[cfg(test)]
mod tests;

use agnostic_net::Net;
use client::Client;
use fulmar_net::{ClientPool, Dialer};
use http1::Http;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
use http3::Http3;
use std::{fmt, future::Future, sync::Arc};

pub use fulmar_net::{
  AcceptorOptions, DialOptions, Family, Keepalive, ProxyOptions, Resolve, ServiceHint,
  SystemResolver, TcpOptions,
};
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
pub use fulmar_net::{TlsClient, TlsServer};
pub use fulmar_proto::{
  Body, BodyLength, BodyParts, BodyReceiver, BodySender, BodySource, Bytes, Closed, ConnectInfo,
  DirectRead, Error, ErrorKind, Field, Fields, InputEnd, InvalidField, InvalidFieldKind,
  InvalidRequest, InvalidRequestKind, Limit, Limits, Method, OptionsError, Origin, Phase, Repeated,
  Request, RequestBody, RequestHead, RequestOptions, Response, ResponseBody, ResponseHead,
  RetryClass, Scheme, SendError, StatusCode, Timeouts, TlsInfo, TlsVersion, Version, Wait,
  pool::{Lane, PoolLimits, PoolStats},
};
#[cfg(feature = "websocket")]
#[cfg_attr(docsrs, doc(cfg(feature = "websocket")))]
pub use fulmar_reactor::{AcceptOptions, ServerRole, WebSocket};
pub use options::ClientOptions;
#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
#[cfg_attr(
  docsrs,
  doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
)]
pub use server::serve_with_http3;
pub use server::{
  BodyWriter, Exchange, Responder, ServeOptions, ServerConnection, ServerOptions, UpgradeError,
  Upgraded, serve,
};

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
  /// normal requests, `max_expansion` is 0, `default_fields` contains a reserved request field,
  /// `versions` or `h2` options are invalid, or the underlying dial options are invalid. With
  /// `http3` or `http3_at`: if one of these origins is not `https`, if there is no HTTP/3 on this
  /// network, or if the `h3` options are invalid.
  pub fn new(options: ClientOptions) -> Result<Self, OptionsError> {
    let split = options.validate_and_split()?;
    #[cfg(feature = "h2")]
    let dial = if split.config.versions.contains(Version::H2) && split.dial.tcp_override().is_none()
    {
      split.dial.with_tcp(fulmar_h2::tcp_options())
    } else {
      split.dial
    };
    #[cfg(not(feature = "h2"))]
    let dial = split.dial;
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    let h3 = Http3::new::<N>(split.http3, split.http3_at, &dial, split.h3)?;
    let dialer = Dialer::<N>::new(dial)?;
    #[cfg(feature = "h2")]
    let protocol = Http::new(
      dialer,
      split.limits,
      split.timeouts,
      split.h2,
      split.config.versions,
      split.h2_prior_knowledge,
    )?;
    #[cfg(not(feature = "h2"))]
    let protocol = Http::new(dialer, split.limits, split.timeouts);
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    let protocol = protocol.with_h3(h3);
    let pool = ClientPool::new(protocol, split.pool, &split.timeouts);
    #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
    http1::offer_late_to(&pool);
    Ok(Self {
      inner: Arc::new(Client::new(pool, split.config)),
    })
  }

  /// Sends `request` and resolves with the response's final head.
  ///
  /// Nothing is sent before the first poll. Dropping the future gives up on the request: if a
  /// connection had not yet started the exchange it returns to the pool, otherwise it closes. One
  /// that is still being made goes on for the next request, for 10 s at most. On tokio it does so
  /// only on the runtime of the client's first request, and ends on any other one.
  ///
  /// A known body and a [`Body::channel`] can be moved by whoever owns the connection. A
  /// [`BodySource`] runs the application's code, so it moves only while the caller polls
  /// `send_request` or the response's body; over HTTP/1.1 that is true for a channel too because
  /// the caller drives the connection, whereas over HTTP/2 and HTTP/3 a channel moves by itself.
  ///
  /// Over HTTP/1.1 a final response can come before the request is completely sent. With
  /// `Connection: close` it discards the remaining request body at once. Otherwise the upload goes
  /// on while the response's body is read, and what is left at its end is discarded. Neither is an
  /// error, and the server may have only a part of the request body.
  ///
  /// If a failure returns the request inside [`SendError`], any default fields or `User-Agent`
  /// added before the first attempt remain on it so a subsequent call does not duplicate them,
  /// while an auto-inserted `Accept-Encoding` header is stripped so automatic decompression still
  /// runs if the caller resubmits the request.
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

  /// The operating system says that the network has changed: what has failed may be tried again,
  /// and alternatives without `persist=1` are forgotten (RFC 7838 §2.2).
  ///
  /// Where a server has refused HTTP/3 itself, that stays.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  #[cfg_attr(
    docsrs,
    doc(cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))
  )]
  pub fn network_changed(&self) {
    self.inner.network_changed();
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
  /// HTTP server connection running on `tokio`.
  pub type ServerConnection = super::ServerConnection<agnostic_net::tokio::Net>;
  /// Incoming HTTP exchange running on `tokio`.
  pub type Exchange = super::Exchange<agnostic_net::tokio::Net>;
  /// Response handle running on `tokio`.
  pub type Responder = super::Responder<agnostic_net::tokio::Net>;
  /// Streaming response body writer running on `tokio`.
  pub type BodyWriter = super::BodyWriter<agnostic_net::tokio::Net>;
  /// Byte stream behind a protocol upgrade running on `tokio`.
  pub type Upgraded = super::Upgraded<agnostic_net::tokio::Net>;
  /// Shared server connection options running on `tokio`.
  pub type ServerOptions = super::ServerOptions<agnostic_net::tokio::Net>;
  /// Options for [`serve`](super::serve) running on `tokio`.
  pub type ServeOptions = super::ServeOptions<agnostic_net::tokio::Net>;
}

/// Type aliases bound to the `smol` runtime.
#[cfg(feature = "smol")]
#[cfg_attr(docsrs, doc(cfg(feature = "smol")))]
pub mod smol {
  /// HTTP client handle running on `smol`.
  pub type ClientHandle = super::ClientHandle<agnostic_net::smol::Net>;
  /// HTTP server connection running on `smol`.
  pub type ServerConnection = super::ServerConnection<agnostic_net::smol::Net>;
  /// Incoming HTTP exchange running on `smol`.
  pub type Exchange = super::Exchange<agnostic_net::smol::Net>;
  /// Response handle running on `smol`.
  pub type Responder = super::Responder<agnostic_net::smol::Net>;
  /// Streaming response body writer running on `smol`.
  pub type BodyWriter = super::BodyWriter<agnostic_net::smol::Net>;
  /// Byte stream behind a protocol upgrade running on `smol`.
  pub type Upgraded = super::Upgraded<agnostic_net::smol::Net>;
  /// Shared server connection options running on `smol`.
  pub type ServerOptions = super::ServerOptions<agnostic_net::smol::Net>;
  /// Options for [`serve`](super::serve) running on `smol`.
  pub type ServeOptions = super::ServeOptions<agnostic_net::smol::Net>;
}
