#![doc = include_str!("../README.md")]
#![doc(
  html_logo_url = "https://raw.githubusercontent.com/slatetrade/fulmar/main/art/logo-slate.png"
)]
#![cfg_attr(docsrs, feature(doc_cfg))]
#![deny(missing_docs)]
#![forbid(unsafe_code)]

mod conn;
#[cfg(test)]
mod debug_probe;
#[cfg(test)]
mod duplex;
mod error;
mod handshake;
mod maybe_tls;
mod options;
mod runtime;
#[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
mod tls;
mod url;

use std::marker::PhantomData;

use agnostic_lite::RuntimeLite;
use agnostic_net::{Net, TcpStream as _};

pub use conn::{ClientRole, ReadHalf, ServerRole, WebSocket, WriteHalf};
pub use error::{AcceptError, ConnectError, Error};
pub use maybe_tls::MaybeTls;
pub use options::{AcceptOptions, ClientOptions};
pub use runtime::Duplex;
pub use uri_proto::{EndpointError, EndpointErrorKind, UriErrorKind};
use websocket_proto::handshake::h1::ServerHandshake;
pub use websocket_proto::{
  Negotiated,
  connection::Closed,
  frame::CloseCode,
  h1_proto::{HeadView, OwnedHead},
  message::Message,
};

/// Connects to a `ws://` or `wss://` URL and completes the opening
/// handshake, dialing and timing over the runtime `N`. Prefer the
/// runtime-specific `tokio::connect` / `smol::connect` wrappers.
///
/// The dialed socket gets `TCP_NODELAY` as [`ClientOptions::with_nodelay`]
/// says: on by default.
///
/// `wss://` needs a TLS feature, and the feature names rustls's crypto
/// provider: `tls-aws-lc-rs`, `tls` (an alias of `tls-aws-lc-rs`), or
/// `tls-ring` for builds that cannot compile aws-lc.
/// The default trust anchors are the webpki (Mozilla) roots — the platform
/// certificate store is **not** consulted, so corporate or custom CAs need a
/// caller-built connector via `ClientOptions::with_tls_connector`.
///
/// Without a caller-built connector, the crypto provider is the first of:
///
/// 1. the process default, when the application installed one with rustls's
///    `CryptoProvider::install_default` (a FIPS provider, say); this crate
///    never installs one itself;
/// 2. aws-lc-rs, when `tls-aws-lc-rs` is on, so both provider features
///    together choose aws-lc-rs;
/// 3. ring.
///
/// That default configuration is built by the first `wss://` connection that
/// uses it and shared by every later one in the process, so TLS 1.3 sessions
/// resume across reconnects. The cache belongs to this crate: a process that
/// uses both `fulmar-reactor` and `fulmar-compio` holds two configs and two
/// TLS session stores. It follows that a process default installed after
/// that first connection is not picked up, and that a caller wanting isolated
/// sessions or another provider passes its own connector.
///
/// `ClientOptions::with_tls_connector`, `tokio::connect` and `smol::connect`
/// are named in plain code rather than linked: each exists only under its own
/// features, and an intra-doc link to a gated item is a rustdoc error in every
/// build without it.
///
/// # Errors
///
/// Returns [`ConnectError`] if the URL is invalid or uses an unsupported
/// scheme, if TCP dialing or TLS setup fails, or if the opening handshake
/// fails or is rejected. If the rendered request target alone already exceeds
/// [`MAX_HEAD_BYTES`](websocket_proto::h1_proto::MAX_HEAD_BYTES) (16 KiB),
/// `connect` rejects before dialing with [`ConnectError::Handshake`] wrapping
/// [`ClientHandshakeError::BufferTooSmall`](websocket_proto::handshake::h1::ClientHandshakeError::BufferTooSmall),
/// where [`BufferTooSmallDetail::needed`](websocket_proto::BufferTooSmallDetail::needed)
/// reports the target's rendered length as a lower bound on the full head
/// length.
pub async fn connect<N: Net>(
  url: &str,
  options: ClientOptions,
) -> Result<
  (
    WebSocket<N::Runtime, ClientRole, MaybeTls<N::TcpStream>>,
    ConnectResponse,
  ),
  ConnectError,
> {
  let endpoint = url::websocket_endpoint(url)?;
  #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
  if endpoint.is_tls() {
    return Err(ConnectError::UnsupportedScheme);
  }
  let request_target = endpoint.request_target();
  let target_len = request_target.rendered_len();
  if target_len > websocket_proto::h1_proto::MAX_HEAD_BYTES {
    return Err(
      websocket_proto::handshake::h1::ClientHandshakeError::BufferTooSmall(
        websocket_proto::BufferTooSmallDetail::new(
          target_len,
          websocket_proto::h1_proto::MAX_HEAD_BYTES,
        ),
      )
      .into(),
    );
  }
  fulmar_trace::debug!(endpoint = ?endpoint, "connecting");
  let tcp = N::TcpStream::connect((endpoint.host_for_dial(), endpoint.port())).await?;
  // Best effort: a socket that keeps Nagle's algorithm is slower, not broken.
  if let Err(error) = tcp.set_nodelay(options.nodelay) {
    fulmar_trace::warn!(
      error = %error,
      nodelay = options.nodelay,
      "could not set TCP_NODELAY; the socket keeps the system default"
    );
  }
  let stream = if endpoint.is_tls() {
    #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
    {
      let connector = match options.tls.clone() {
        Some(connector) => connector,
        None => tls::default_tls_connector()?,
      };
      let domain = rustls::pki_types::ServerName::try_from(endpoint.host_for_dial().to_string())
        .map_err(|_| ConnectError::InvalidServerName)?;
      MaybeTls::Tls(Box::new(connector.connect(domain, tcp).await?))
    }
    #[cfg(not(any(feature = "tls-ring", feature = "tls-aws-lc-rs")))]
    unreachable!("wss:// is rejected above without a TLS feature")
  } else {
    MaybeTls::Plain(tcp)
  };
  let target = request_target.to_cow();
  client::<N::Runtime, _>(
    stream,
    endpoint.host_header(uri_proto::DefaultPort::Keep),
    &target,
    options,
  )
  .await
}

/// Completes the client handshake over a caller-provided stream (custom
/// dialers, proxies, pre-wrapped TLS); `R` supplies the timers.
///
/// The stream is used as given: its socket options, `TCP_NODELAY` among them,
/// are the caller's to set. [`ClientOptions::with_nodelay`] applies only to
/// the socket [`connect`] dials.
pub async fn client<R: RuntimeLite, S: Duplex>(
  stream: S,
  host: &str,
  path_and_query: &str,
  options: ClientOptions,
) -> Result<(WebSocket<R, ClientRole, S>, ConnectResponse), ConnectError> {
  let (stream, outcome) = handshake::drive_client(stream, host, path_and_query, &options).await?;
  let ws = WebSocket::<R, _, _>::client(stream, &outcome.negotiated, &options, outcome.leftover);
  Ok((
    ws,
    ConnectResponse {
      negotiated: outcome.negotiated,
      head: outcome.head,
    },
  ))
}

/// Accepts one WebSocket upgrade on a caller-provided stream, committing the
/// 101 unconditionally. Servers that authorize requests first use
/// [`accept_pending`].
pub async fn accept<R: RuntimeLite, S: Duplex>(
  stream: S,
  options: AcceptOptions,
) -> Result<(WebSocket<R, ServerRole, S>, RequestSummary), AcceptError> {
  accept_pending::<R, S>(stream, options)
    .await?
    .accept()
    .await
}

/// Reads one upgrade request and stops BEFORE answering, so the caller can
/// authorize it — inspect [`PendingAccept::request`] for Origin, Host, path,
/// query, or auth headers (`Authorization`, `Cookie`, or custom headers via
/// [`RequestSummary::head`] and [`OwnedHead::view`]) — and decide between
/// [`PendingAccept::accept`] and [`PendingAccept::reject`] without
/// establishing the connection first.
///
/// For security-sensitive headers (such as `Authorization` or `Cookie`),
/// prefer [`HeadView::header_all`] over [`HeadView::header`] so duplicate
/// field lines are observed in full rather than reduced to the first line.
pub async fn accept_pending<R: RuntimeLite, S: Duplex>(
  mut stream: S,
  options: AcceptOptions,
) -> Result<PendingAccept<R, S>, AcceptError> {
  let pending = handshake::drive_server_request(&mut stream, &options).await?;
  Ok(PendingAccept {
    stream,
    handshake: pending.handshake,
    summary: pending.summary,
    buffered: pending.buffered,
    options,
    _rt: PhantomData,
  })
}

/// An upgrade request that has been read but not yet answered. Inspect
/// [`request`](Self::request), then [`accept`](Self::accept) or
/// [`reject`](Self::reject).
///
/// `Debug` prints the handshake and the request summary through their own
/// `Debug`, and how many bytes the client pipelined behind its request. It
/// prints no stream, no option and no pipelined byte: the stream is the
/// caller's, the options carry the response headers, and the pipelined bytes
/// are the peer's first frames.
pub struct PendingAccept<R, S> {
  stream: S,
  /// Classified, carrying RFC 6455 §4.2.2's request-bound answer — settled
  /// while the request was readable, and held by the one connection that can
  /// write it — and still owing the peer whichever answer the application
  /// chooses.
  handshake: ServerHandshake,
  summary: RequestSummary,
  /// Frames the client pipelined behind its request head; they belong to the
  /// connection machine, not to the handshake.
  buffered: Vec<u8>,
  options: AcceptOptions,
  _rt: PhantomData<fn() -> R>,
}

impl<R, S> core::fmt::Debug for PendingAccept<R, S> {
  /// The pipelined byte count, the handshake and the summary through their own
  /// `Debug`; never the stream, the options or the pipelined bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("PendingAccept")
      .field("buffered_len", &self.buffered.len())
      .field("handshake", &self.handshake)
      .field("summary", &self.summary)
      .finish_non_exhaustive()
  }
}

impl<R: RuntimeLite, S: Duplex> PendingAccept<R, S> {
  /// The upgrade request awaiting a decision.
  pub fn request(&self) -> &RequestSummary {
    &self.summary
  }
  /// Sends the 101 and establishes the connection.
  pub async fn accept(self) -> Result<(WebSocket<R, ServerRole, S>, RequestSummary), AcceptError> {
    let (stream, outcome) = handshake::finish_accept(
      self.stream,
      self.handshake,
      self.summary,
      self.buffered,
      &self.options,
    )
    .await?;
    let ws =
      WebSocket::<R, _, _>::server(stream, &outcome.negotiated, &self.options, outcome.leftover);
    Ok((ws, outcome.summary))
  }
  /// Answers with a non-101 rejection (status 300–599) and drops the
  /// transport.
  ///
  /// The status decides what the answer carries beyond `Connection: close`: a
  /// 426 also carries `Upgrade: websocket` and the `upgrade` option in its
  /// `Connection` list (RFC 9110 §15.5.22 and §7.8), whatever reason phrase it
  /// is given.
  pub async fn reject(mut self, status: u16, reason: &str) -> Result<(), AcceptError> {
    handshake::finish_reject(&mut self.stream, self.handshake, status, reason).await
  }
}

/// The negotiation outcome and 101 response head of a completed client
/// handshake.
///
/// `Debug` reports whether a subprotocol was selected (never its name), the
/// agreed deflate parameters when the `deflate` feature is enabled, and
/// [`OwnedHead`]'s redacted summary of the 101 head.
#[derive(Clone)]
pub struct ConnectResponse {
  pub(crate) negotiated: websocket_proto::Negotiated,
  /// The 101 response head.
  head: OwnedHead,
}

impl core::fmt::Debug for ConnectResponse {
  /// Whether a subprotocol was negotiated, never which, the agreed deflate
  /// parameters on the `deflate` feature, and the 101 head's redacted `Debug`.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let mut debug = f.debug_struct("ConnectResponse");
    debug.field(
      "subprotocol_selected",
      &self.negotiated.subprotocol().is_some(),
    );
    #[cfg(feature = "deflate")]
    debug.field("deflate", &self.negotiated.deflate());
    debug.field("head", &self.head).finish_non_exhaustive()
  }
}

impl ConnectResponse {
  /// The agreed subprotocol, when one was negotiated.
  pub fn subprotocol(&self) -> Option<&str> {
    self.negotiated.subprotocol()
  }
  /// The agreed permessage-deflate parameters, when negotiated.
  #[cfg(feature = "deflate")]
  #[cfg_attr(docsrs, doc(cfg(feature = "deflate")))]
  pub fn deflate(&self) -> Option<websocket_proto::negotiation::DeflateParams> {
    self.negotiated.deflate()
  }
  /// The 101 response head, carrying fields the handshake does not consume
  /// itself (such as `Set-Cookie`). Call [`OwnedHead::view`] to inspect its
  /// header fields (the status is always `101`; [`HeadView`] exposes no
  /// response status line).
  pub fn head(&self) -> &OwnedHead {
    &self.head
  }
}

/// tokio-runtime entry points.
#[cfg(feature = "tokio")]
#[cfg_attr(docsrs, doc(cfg(feature = "tokio")))]
pub mod tokio {
  use super::*;

  type Rt = agnostic_lite::tokio::TokioRuntime;
  type Tcp = <agnostic_net::tokio::Net as Net>::TcpStream;

  /// The connection type [`connect`] returns.
  pub type ClientWebSocket = WebSocket<Rt, ClientRole, MaybeTls<Tcp>>;

  /// See [`crate::connect`].
  pub async fn connect(
    url: &str,
    options: ClientOptions,
  ) -> Result<(ClientWebSocket, ConnectResponse), ConnectError> {
    super::connect::<agnostic_net::tokio::Net>(url, options).await
  }
  /// See [`crate::client`].
  pub async fn client<S: Duplex>(
    stream: S,
    host: &str,
    path_and_query: &str,
    options: ClientOptions,
  ) -> Result<(WebSocket<Rt, ClientRole, S>, ConnectResponse), ConnectError> {
    super::client::<Rt, S>(stream, host, path_and_query, options).await
  }
  /// See [`crate::accept`].
  pub async fn accept<S: Duplex>(
    stream: S,
    options: AcceptOptions,
  ) -> Result<(WebSocket<Rt, ServerRole, S>, RequestSummary), AcceptError> {
    super::accept::<Rt, S>(stream, options).await
  }
  /// See [`crate::accept_pending`].
  pub async fn accept_pending<S: Duplex>(
    stream: S,
    options: AcceptOptions,
  ) -> Result<PendingAccept<Rt, S>, AcceptError> {
    super::accept_pending::<Rt, S>(stream, options).await
  }
}

/// smol-runtime entry points.
#[cfg(feature = "smol")]
#[cfg_attr(docsrs, doc(cfg(feature = "smol")))]
pub mod smol {
  use super::*;

  type Rt = agnostic_lite::smol::SmolRuntime;
  type Tcp = <agnostic_net::smol::Net as Net>::TcpStream;

  /// The connection type [`connect`] returns.
  pub type ClientWebSocket = WebSocket<Rt, ClientRole, MaybeTls<Tcp>>;

  /// See [`crate::connect`].
  pub async fn connect(
    url: &str,
    options: ClientOptions,
  ) -> Result<(ClientWebSocket, ConnectResponse), ConnectError> {
    super::connect::<agnostic_net::smol::Net>(url, options).await
  }
  /// See [`crate::client`].
  pub async fn client<S: Duplex>(
    stream: S,
    host: &str,
    path_and_query: &str,
    options: ClientOptions,
  ) -> Result<(WebSocket<Rt, ClientRole, S>, ConnectResponse), ConnectError> {
    super::client::<Rt, S>(stream, host, path_and_query, options).await
  }
  /// See [`crate::accept`].
  pub async fn accept<S: Duplex>(
    stream: S,
    options: AcceptOptions,
  ) -> Result<(WebSocket<Rt, ServerRole, S>, RequestSummary), AcceptError> {
    super::accept::<Rt, S>(stream, options).await
  }
  /// See [`crate::accept_pending`].
  pub async fn accept_pending<S: Duplex>(
    stream: S,
    options: AcceptOptions,
  ) -> Result<PendingAccept<Rt, S>, AcceptError> {
    super::accept_pending::<Rt, S>(stream, options).await
  }
}

/// Owned snapshot of an accepted upgrade request.
///
/// The borrowed request view dies with the handshake buffer; this carries
/// the routing-relevant fields plus the owned upgrade request head
/// ([`head`](Self::head)) so callers of [`accept_pending`] can inspect
/// `Authorization`, `Cookie`, or custom headers before accepting or rejecting.
///
/// Keeping the summary keeps that head, credentials included: every
/// `Authorization` and `Cookie` line the client sent stays in memory, up to
/// [`MAX_HEAD_BYTES`](websocket_proto::h1_proto::MAX_HEAD_BYTES) (16 KiB), for
/// as long as the summary or a clone of it lives. A server that holds a summary
/// per connection for routing can copy out what it needs and drop the summary.
///
/// `Debug` prints the lengths of the path and the host, whether a query and
/// an origin are present, and [`OwnedHead`]'s redacted summary (block length
/// and field count). It prints none of the values: the path, query, and
/// headers can carry credentials or tokens, and the caller reads them through
/// the accessors.
#[derive(Clone)]
pub struct RequestSummary {
  pub(crate) path: smol_str::SmolStr,
  pub(crate) query: Option<smol_str::SmolStr>,
  pub(crate) host: smol_str::SmolStr,
  pub(crate) origin: Option<smol_str::SmolStr>,
  pub(crate) head: OwnedHead,
}

impl core::fmt::Debug for RequestSummary {
  /// The path's and the host's lengths, whether a query and an origin are
  /// present, and the owned head's redacted summary; never any value or raw
  /// header bytes.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("RequestSummary")
      .field("path_len", &self.path.len())
      .field("has_query", &self.query.is_some())
      .field("host_len", &self.host.len())
      .field("has_origin", &self.origin.is_some())
      .field("head", &self.head)
      .finish_non_exhaustive()
  }
}

impl RequestSummary {
  /// The resource path (always `/`-leading).
  pub fn path(&self) -> &str {
    self.path.as_str()
  }

  /// The query component, when the target carried one.
  pub fn query(&self) -> Option<&str> {
    self.query.as_deref()
  }

  /// The effective authority the request addressed.
  pub fn host(&self) -> &str {
    self.host.as_str()
  }

  /// The Origin header, when present.
  pub fn origin(&self) -> Option<&str> {
    self.origin.as_deref()
  }

  /// The owned upgrade request head, bounded by
  /// [`MAX_HEAD_BYTES`](websocket_proto::h1_proto::MAX_HEAD_BYTES) (16 KiB)
  /// and [`MAX_HEADERS`](websocket_proto::h1_proto::MAX_HEADERS).
  ///
  /// Call [`OwnedHead::view`] to inspect request headers such as
  /// `Authorization`, `Cookie`, or custom application headers before
  /// accepting or rejecting a [`PendingAccept`]. For authorization checks on
  /// non-list headers, prefer [`HeadView::header_all`] over
  /// [`HeadView::header`] so a request carrying duplicate field lines is
  /// observed in full rather than authorized against the first line alone.
  ///
  /// The head holds the request's credentials, so it lives as long as the
  /// summary does; see [`RequestSummary`].
  pub fn head(&self) -> &OwnedHead {
    &self.head
  }
}

/// The Sans-I/O protocol layer, re-exported as an escape hatch for bespoke
/// handshake or framing flows the driver API does not cover.
pub mod proto {
  pub use websocket_proto::*;
}
