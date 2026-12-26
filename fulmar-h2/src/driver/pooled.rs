//! HTTP/2 [`Protocol`] for [`fulmar_net::ClientPool`], plus [`Never`] and [`tcp_options`].

use crate::{ClientConnection, Options};
use agnostic_net::{Net, runtime::RuntimeLite};
use fulmar_net::{Dialer, Established, Exclusive, NetStream, Protocol, TcpOptions};
use fulmar_proto::{Error, ErrorKind, OptionsError, Origin, RetryClass, Version};
use std::{
  fmt,
  future::Future,
  pin::Pin,
  sync::Arc,
  task::{Context, Poll, Waker},
};

/// Default `TCP_NOTSENT_LOWAT` in octets for HTTP/2 sockets on Linux and Android (128 KiB).
const H2_NOTSENT_LOWAT: u32 = 131_072;

/// A type without values: HTTP/2 has no exclusive connections.
pub enum Never {}

impl Exclusive for Never {
  fn poll_spoiled(&mut self, _cx: &mut Context<'_>) -> Poll<()> {
    match *self {}
  }
}

impl fmt::Debug for Never {
  fn fmt(&self, _f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match *self {}
  }
}

/// What HTTP/2 wants of TCP, on either side: no delay, and on Linux and Android at most 128 KiB
/// in the kernel that it cannot send yet.
///
/// What lies unsent in the kernel buffer can no longer be put in another order, so holding more
/// makes urgent responses wait behind bulk data.
pub fn tcp_options() -> TcpOptions {
  TcpOptions::new()
    .with_nodelay(true)
    .with_notsent_lowat(Some(H2_NOTSENT_LOWAT))
}

/// HTTP/2 for [`fulmar_net::ClientPool`].
///
/// An `https` origin is offered `h2` alone by ALPN (RFC 9113 §3.3). An `http` origin is spoken
/// to with prior knowledge (RFC 9113 §3.2).
pub struct H2<N: Net> {
  dialer: Dialer<N>,
  options: Arc<Options>,
}

impl<N: Net> Clone for H2<N> {
  fn clone(&self) -> Self {
    Self {
      dialer: self.dialer.clone(),
      options: Arc::clone(&self.options),
    }
  }
}

impl<N: Net> fmt::Debug for H2<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("H2")
      .field("dialer", &self.dialer)
      .field("options", &self.options)
      .finish()
  }
}

impl<N: Net> H2<N> {
  /// Creates an HTTP/2 protocol driver for [`fulmar_net::ClientPool`].
  ///
  /// Give `dialer` [`tcp_options`] and the TLS configuration that you want.
  ///
  /// # Errors
  ///
  /// Returns [`OptionsError`] if `options` fails [`Options::check`].
  pub fn new(dialer: Dialer<N>, options: Options) -> Result<Self, OptionsError> {
    options.check()?;
    Ok(Self {
      dialer,
      options: Arc::new(options),
    })
  }

  /// Creates a [`ClientConnection`] over `stream`, which must already have agreed on `h2`
  /// (or speak prior-knowledge HTTP/2 without TLS), and starts its driver on `N::Runtime`.
  ///
  /// Call this inside `N::Runtime` because it spawns the detached driver task.
  pub fn adopt(&self, stream: NetStream<N::TcpStream>) -> ClientConnection {
    let (conn, driver) = ClientConnection::new_checked::<N>(stream, &self.options);
    N::Runtime::spawn_detach(async move {
      match driver.await {
        Ok(()) => {
          fulmar_trace::debug!("adopted http2 client driver finished");
        }
        Err(err) => {
          fulmar_trace::debug!(
            kind = ?err.kind(),
            "adopted http2 client driver ended with error"
          );
        }
      }
    });
    conn
  }
}

impl<N: Net> Protocol for H2<N> {
  type Exclusive = Never;
  type Shared = ClientConnection;

  fn connect(
    &self,
    to: &Origin,
    at_most: Version,
  ) -> Pin<Box<dyn Future<Output = Result<Established<Self>, Error>> + Send>> {
    if at_most < Version::H2 {
      return Box::pin(std::future::ready(Err(Error::new(
        ErrorKind::OtherVersion,
        RetryClass::Unprocessed,
      ))));
    }

    let this = self.clone();
    let origin = to.clone();
    Box::pin(async move {
      let mut stream = this.dialer.dial(&origin, &[Version::H2]).await?;
      // RFC 9113 §3.3 requires TLS ALPN to negotiate `h2` on `https` origins.
      if origin.is_tls() && stream.info().version() != Some(Version::H2) {
        let mut cx = Context::from_waker(Waker::noop());
        let _ = stream.poll_shutdown(&mut cx);
        drop(stream);
        return Err(Error::new(ErrorKind::OtherVersion, RetryClass::Unprocessed));
      }
      Ok(Established::Shared(this.adopt(stream)))
    })
  }
}
