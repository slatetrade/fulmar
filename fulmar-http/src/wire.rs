//! Private protocol-to-exchange seam for the HTTP client.

#[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
pub(crate) use crate::http3::Beside;
use fulmar_net::{Lease, Protocol};
use fulmar_proto::{Origin, Request, RequestHead, Response, SendError, Version};
use std::{future::Future, time::Instant};

/// Uninhabited per-exchange HTTP/3 handle when HTTP/3 is disabled.
#[cfg(not(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
pub(crate) enum Beside {}

#[cfg(not(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
impl Beside {
  pub(crate) fn may_retry_421(&self) -> bool {
    match *self {}
  }
}

/// How an exchange ended for HTTP/3 retry decisions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Ended {
  AsIt,
  Misdirected,
  Lost,
}

/// A protocol, and how a request goes over what it has made.
///
/// Kept private to this crate; unit tests implement it over simulated links.
pub(crate) trait Wire: Protocol + Sized {
  /// The async runtime used for timers and pool tasks.
  type Runtime: agnostic_lite::RuntimeLite;

  /// Runs one request/response exchange on `lease`, bounded by `total`.
  fn exchange(
    lease: Lease<Self>,
    request: Request,
    total: Option<Instant>,
  ) -> impl Future<Output = Result<Response, SendError>> + Send;

  /// Whether the request is for the origin that its URI names. A `host` of the caller's may name
  /// another one.
  fn speaks(&self, head: &RequestHead) -> bool {
    let _ = head;
    true
  }

  /// Called right before [`exchange`](Self::exchange) with the checked-out `lease`.
  ///
  /// `first_try` is `true` on the initial attempt of a request and `false` on automatic retries.
  fn begin(
    &self,
    to: &Origin,
    lease: &Lease<Self>,
    first_try: bool,
    speaks: bool,
  ) -> Option<Beside> {
    let _ = (to, lease, first_try, speaks);
    None
  }

  /// Called right after [`exchange`](Self::exchange) completes with its `outcome`.
  fn end(
    &self,
    to: &Origin,
    beside: Option<Beside>,
    outcome: &Result<Response, SendError>,
    speaks: bool,
  ) -> Ended {
    let _ = (to, beside, outcome, speaks);
    Ended::AsIt
  }

  /// The highest version that a request to `to` may go over.
  ///
  /// The pool gives a request to an open HTTP/3 connection before any other. So one that a server has
  /// refused over HTTP/3 would go there again, unless its checkout asks for less.
  fn highest(&self, to: &Origin, speaks: bool) -> Version {
    let _ = (to, speaks);
    Version::H3
  }

  /// Notifies the protocol that the operating system reported a network change.
  #[cfg(all(feature = "h3", any(feature = "tls-aws-lc-rs", feature = "tls-ring")))]
  fn network_changed(&self) {}
}
