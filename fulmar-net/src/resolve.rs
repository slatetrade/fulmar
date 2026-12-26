//! Asynchronous name resolution and RFC 9460 service hints.

use agnostic_net::Net;
use fulmar_proto::Version;
use std::{
  fmt,
  future::{Future, ready},
  io,
  marker::PhantomData,
  net::SocketAddr,
  pin::Pin,
};

/// Resolves a host name and port to socket addresses, and optionally looks up RFC 9460 HTTPS
/// service records.
pub trait Resolve: Send + Sync + 'static {
  /// Resolves `host` and `port` into candidate socket addresses.
  fn resolve(
    &self,
    host: &str,
    port: u16,
  ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;

  /// The HTTPS record of RFC 9460, if this resolver can ask for one. Only a client with HTTP/3
  /// calls it.
  fn service(
    &self,
    host: &str,
    port: u16,
  ) -> Pin<Box<dyn Future<Output = Option<ServiceHint>> + Send>> {
    let _ = (host, port);
    Box::pin(ready(None))
  }
}

/// Parameters learned from an RFC 9460 HTTPS service record.
///
/// `Debug` prints counts, versions, and the port, and never the target host name.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ServiceHint {
  versions: Vec<Version>,
  port: Option<u16>,
  target: Option<String>,
  addresses: Vec<SocketAddr>,
}

impl ServiceHint {
  /// Creates an empty service hint.
  pub const fn new() -> Self {
    Self {
      versions: Vec::new(),
      port: None,
      target: None,
      addresses: Vec::new(),
    }
  }

  /// HTTP versions advertised by the record's `alpn` parameter.
  pub fn versions(&self) -> &[Version] {
    &self.versions
  }

  /// Alternate port advertised by the record, if any.
  pub const fn port(&self) -> Option<u16> {
    self.port
  }

  /// Target host name advertised by the record, if any.
  pub fn target(&self) -> Option<&str> {
    self.target.as_deref()
  }

  /// Address hints (`ipv4hint` / `ipv6hint`) carried by the record.
  pub fn addresses(&self) -> &[SocketAddr] {
    &self.addresses
  }

  /// Sets [`versions`](Self::versions).
  #[must_use]
  pub fn with_versions(mut self, versions: impl IntoIterator<Item = Version>) -> Self {
    self.versions = versions.into_iter().collect();
    self
  }

  /// Sets [`port`](Self::port).
  #[must_use]
  pub const fn with_port(mut self, port: u16) -> Self {
    self.port = Some(port);
    self
  }

  /// Sets [`target`](Self::target).
  #[must_use]
  pub fn with_target(mut self, target: impl Into<String>) -> Self {
    self.target = Some(target.into());
    self
  }

  /// Sets [`addresses`](Self::addresses).
  #[must_use]
  pub fn with_addresses(mut self, addresses: impl IntoIterator<Item = SocketAddr>) -> Self {
    self.addresses = addresses.into_iter().collect();
    self
  }
}

impl fmt::Debug for ServiceHint {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ServiceHint")
      .field("versions", &self.versions)
      .field("port", &self.port)
      .field("target_len", &self.target.as_ref().map(String::len))
      .field("addresses_len", &self.addresses.len())
      .finish()
  }
}

/// The operating system's resolver, through `agnostic_net`. [`Resolve::service`] always returns
/// `None`.
pub struct SystemResolver<N: Net> {
  _net: PhantomData<fn() -> N>,
}

impl<N: Net> SystemResolver<N> {
  /// Creates a resolver backed by `N`'s blocking lookup.
  pub const fn new() -> Self {
    Self { _net: PhantomData }
  }
}

impl<N: Net> Default for SystemResolver<N> {
  fn default() -> Self {
    Self::new()
  }
}

impl<N: Net> Clone for SystemResolver<N> {
  fn clone(&self) -> Self {
    *self
  }
}

impl<N: Net> Copy for SystemResolver<N> {}

impl<N: Net> fmt::Debug for SystemResolver<N> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SystemResolver").finish()
  }
}

impl<N: Net> Resolve for SystemResolver<N> {
  fn resolve(
    &self,
    host: &str,
    port: u16,
  ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
    let fut = agnostic_net::ToSocketAddrs::<N::Runtime>::to_socket_addrs(&(host, port));
    Box::pin(async move {
      let addrs = fut.await?;
      Ok(addrs.collect())
    })
  }
}
