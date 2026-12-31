//! Private protocol-to-exchange seam for the HTTP client.

use fulmar_net::{Lease, Protocol};
use fulmar_proto::{Origin, Request, Response, SendError, Version};
use std::{future::Future, time::Instant};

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

  /// An exchange over HTTP/3 has failed because the server wants another version. Nobody has heard
  /// of it yet.
  fn other_version(&self, to: &Origin) {
    let _ = to;
  }

  /// The highest version that a request to `to` may go over.
  ///
  /// The pool gives a request to an open HTTP/3 connection before any other. So one that a server has
  /// refused over HTTP/3 would go there again, unless its checkout asks for less.
  fn highest(&self, to: &Origin) -> Version {
    let _ = to;
    Version::H3
  }

  /// A connection to `to` whose handshake goes on and that takes marked requests.
  fn early(&self, to: &Origin) -> Option<Self::Shared> {
    let _ = to;
    None
  }
}
