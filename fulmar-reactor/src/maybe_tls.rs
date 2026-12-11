//! The stream behind [`connect`](crate::connect): plain TCP or TLS over TCP,
//! unified so the function's return type stays concrete. The split into
//! read/write halves happens afterward, inside the connection.

use std::{
  io,
  pin::Pin,
  task::{Context, Poll},
};

/// Plain TCP (`ws://`) or TLS over TCP (`wss://`, under a TLS feature).
///
/// `Debug` prints the variant alone and asks nothing of `S`. It prints neither
/// the stream nor the TLS session over it: a stream the caller supplies prints
/// what it likes, and a TLS session can hold buffered plaintext.
pub enum MaybeTls<S> {
  /// `ws://`.
  Plain(S),
  /// `wss://`. Boxed: the TLS state dwarfs the plain variant.
  #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
  #[cfg_attr(docsrs, doc(cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))))]
  Tls(Box<futures_rustls::client::TlsStream<S>>),
}

impl<S> core::fmt::Debug for MaybeTls<S> {
  /// The variant's name alone; never the stream or the TLS session.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match self {
      Self::Plain(_) => f.debug_struct("Plain").finish_non_exhaustive(),
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      Self::Tls(_) => f.debug_struct("Tls").finish_non_exhaustive(),
    }
  }
}

impl<S: futures_util::AsyncRead + futures_util::AsyncWrite + Unpin> futures_util::AsyncRead
  for MaybeTls<S>
{
  fn poll_read(
    self: Pin<&mut Self>,
    cx: &mut Context<'_>,
    b: &mut [u8],
  ) -> Poll<io::Result<usize>> {
    match self.get_mut() {
      Self::Plain(s) => Pin::new(s).poll_read(cx, b),
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      Self::Tls(s) => Pin::new(&mut **s).poll_read(cx, b),
    }
  }
}

impl<S: futures_util::AsyncRead + futures_util::AsyncWrite + Unpin> futures_util::AsyncWrite
  for MaybeTls<S>
{
  fn poll_write(self: Pin<&mut Self>, cx: &mut Context<'_>, b: &[u8]) -> Poll<io::Result<usize>> {
    match self.get_mut() {
      Self::Plain(s) => Pin::new(s).poll_write(cx, b),
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      Self::Tls(s) => Pin::new(&mut **s).poll_write(cx, b),
    }
  }
  fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match self.get_mut() {
      Self::Plain(s) => Pin::new(s).poll_flush(cx),
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      Self::Tls(s) => Pin::new(&mut **s).poll_flush(cx),
    }
  }
  fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
    match self.get_mut() {
      Self::Plain(s) => Pin::new(s).poll_close(cx),
      #[cfg(any(feature = "tls-ring", feature = "tls-aws-lc-rs"))]
      Self::Tls(s) => Pin::new(&mut **s).poll_close(cx),
    }
  }
}

#[cfg(test)]
mod tests;
