//! Loopback-only HTTP/3 `CONNECT-UDP` proxy example (RFC 9298).
//!
//! Per RFC 9298 §7: "HTTP servers that support UDP proxying ought to restrict its use to
//! authenticated users." This example has no authentication and therefore only dials loopback
//! targets (`127.0.0.0/8` or `::1`), refusing every other target with `403 Forbidden`.
//!
//! Usage: `udp_proxy [address]`
#![forbid(unsafe_code)]

use core::{
  future::poll_fn,
  task::{Context, Poll},
};
use fulmar_h3::{Exchange, UdpTunnel, engine::DatagramError};
use fulmar_proto::{Bytes, Response, StatusCode};
use std::{
  io,
  net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _},
};

/// Minimal runtime-agnostic UDP socket interface for forwarding one proxied tunnel.
pub trait ProxyUdp: Sized {
  /// Binds an ephemeral loopback socket matching `target`'s address family and connects it to
  /// `target`.
  fn bind_connect(target: SocketAddr) -> io::Result<Self>;
  /// Polls for an incoming UDP datagram from the connected target.
  fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>>;
  /// Polls to send one UDP datagram to the connected target.
  fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>>;
}

#[cfg(feature = "tokio")]
impl ProxyUdp for tokio::net::UdpSocket {
  fn bind_connect(target: SocketAddr) -> io::Result<Self> {
    let bind_addr = match target {
      SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
      SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
    };
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    std_sock.connect(target)?;
    std_sock.set_nonblocking(true)?;
    Self::from_std(std_sock)
  }

  fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
    let mut read_buf = tokio::io::ReadBuf::new(buf);
    match tokio::net::UdpSocket::poll_recv(self, cx, &mut read_buf) {
      Poll::Ready(Ok(())) => Poll::Ready(Ok(read_buf.filled().len())),
      Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
      Poll::Pending => Poll::Pending,
    }
  }

  fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    tokio::net::UdpSocket::poll_send(self, cx, buf)
  }
}

#[cfg(feature = "smol")]
impl ProxyUdp for async_io::Async<std::net::UdpSocket> {
  fn bind_connect(target: SocketAddr) -> io::Result<Self> {
    let bind_addr = match target {
      SocketAddr::V4(_) => SocketAddr::from((Ipv4Addr::LOCALHOST, 0)),
      SocketAddr::V6(_) => SocketAddr::from((Ipv6Addr::LOCALHOST, 0)),
    };
    let std_sock = std::net::UdpSocket::bind(bind_addr)?;
    std_sock.connect(target)?;
    Self::new(std_sock)
  }

  fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut [u8]) -> Poll<io::Result<usize>> {
    loop {
      match self.get_ref().recv(buf) {
        Ok(n) => return Poll::Ready(Ok(n)),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => match self.poll_readable(cx) {
          Poll::Ready(Ok(())) => continue,
          Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
          Poll::Pending => return Poll::Pending,
        },
        Err(err) => return Poll::Ready(Err(err)),
      }
    }
  }

  fn poll_send(&self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    loop {
      match self.get_ref().send(buf) {
        Ok(n) => return Poll::Ready(Ok(n)),
        Err(err) if err.kind() == io::ErrorKind::WouldBlock => match self.poll_writable(cx) {
          Poll::Ready(Ok(())) => continue,
          Poll::Ready(Err(err)) => return Poll::Ready(Err(err)),
          Poll::Pending => return Poll::Pending,
        },
        Err(err) => return Poll::Ready(Err(err)),
      }
    }
  }
}

/// Resolves a `connect-udp` `(host, port)` pair only if it resolves exclusively to loopback
/// addresses; returns `None` for any non-loopback or unresolvable target.
pub fn resolve_loopback(host: &str, port: u16) -> Option<SocketAddr> {
  if let Ok(ip) = host.parse::<IpAddr>() {
    return ip.is_loopback().then(|| SocketAddr::new(ip, port));
  }
  let mut addrs = (host, port).to_socket_addrs().ok()?;
  let first = addrs.next()?;
  if !first.ip().is_loopback() {
    return None;
  }
  for addr in addrs {
    if !addr.ip().is_loopback() {
      return None;
    }
  }
  Some(first)
}

/// Handles one incoming HTTP/3 exchange in a single task: rejects non-`connect-udp` or
/// non-loopback targets with `403 Forbidden`, otherwise upgrades and forwards UDP payloads in both
/// directions until the tunnel ends.
pub async fn handle_exchange<S: ProxyUdp>(exchange: Exchange) {
  let target = UdpTunnel::target(exchange.request().head())
    .and_then(|(host, port)| resolve_loopback(&host, port));
  let (req, responder) = exchange.into_parts();
  drop(req);

  let Some(target) = target else {
    let _ = responder
      .respond(Response::new(StatusCode::FORBIDDEN))
      .await;
    return;
  };
  let Ok(sock) = S::bind_connect(target) else {
    let _ = responder
      .respond(Response::new(StatusCode::BAD_GATEWAY))
      .await;
    return;
  };
  let Ok(head) = Response::new(StatusCode::OK).with_field("capsule-protocol", "?1") else {
    return;
  };
  let Ok(tunnel) = responder.upgrade(head.map_body(|_| ())).await else {
    return;
  };
  proxy_tunnel(UdpTunnel::new(tunnel), sock).await;
}

/// Forwards UDP payloads between `tunnel` and `sock` in both directions inside one task.
pub async fn proxy_tunnel<S: ProxyUdp>(mut tunnel: UdpTunnel, sock: S) {
  let mut pending_udp: Option<Bytes> = None;
  let mut rx_buf = vec![0u8; 65_535];

  poll_fn(|cx| {
    loop {
      let mut made_progress = false;

      if let Some(pkt) = pending_udp.as_ref() {
        match sock.poll_send(cx, pkt) {
          Poll::Ready(Ok(_) | Err(_)) => {
            pending_udp = None;
            made_progress = true;
          }
          Poll::Pending => {}
        }
      }

      if pending_udp.is_none() {
        match tunnel.poll_recv(cx) {
          Poll::Ready(Ok(pkt)) => {
            pending_udp = Some(pkt);
            made_progress = true;
          }
          Poll::Ready(Err(_)) => return Poll::Ready(()),
          Poll::Pending => {}
        }
      }

      match sock.poll_recv(cx, &mut rx_buf) {
        Poll::Ready(Ok(n)) => {
          made_progress = true;
          if let Some(slice) = rx_buf.get(..n)
            && matches!(tunnel.send(slice), Err(DatagramError::Closed))
          {
            return Poll::Ready(());
          }
        }
        Poll::Ready(Err(_)) => return Poll::Ready(()),
        Poll::Pending => {}
      }

      if !made_progress {
        return Poll::Pending;
      }
    }
  })
  .await;

  tunnel.close();
}

#[cfg(feature = "tokio")]
fn build_tls_server() -> std::sync::Arc<fulmar_tls::rustls::ServerConfig> {
  use fulmar_tls::rustls::{
    crypto::Identity,
    pki_types::{CertificateDer, PrivateKeyDer},
  };
  use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, DnType, IsCa, KeyPair};
  use std::sync::Arc;

  let mut ca_params = CertificateParams::new(Vec::<String>::new()).expect("ca params");
  ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  ca_params
    .distinguished_name
    .push(DnType::CommonName, "fulmar-h3 udp_proxy CA");
  let ca_key = KeyPair::generate().expect("ca key");
  let issuer = CertifiedIssuer::self_signed(ca_params, ca_key).expect("ca issuer");
  std::fs::write("cert.pem", issuer.pem()).expect("write cert.pem");

  let leaf_params = CertificateParams::new(["localhost".to_owned()]).expect("leaf params");
  let leaf_key = KeyPair::generate().expect("leaf key");
  let leaf_cert: CertificateDer<'static> = leaf_params
    .signed_by(&leaf_key, &issuer)
    .expect("sign localhost cert")
    .into();
  let identity = Identity::from_cert_chain(vec![leaf_cert]).expect("identity");
  let config = fulmar_tls::server_config_builder()
    .with_no_client_auth()
    .with_single_cert(Arc::new(identity), PrivateKeyDer::from(leaf_key))
    .expect("rustls server config");
  Arc::new(fulmar_tls::quic_server_config(&config))
}

#[cfg(feature = "tokio")]
#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
  use core::time::Duration;
  use fulmar_h3::{Limits, ServerEndpoint, ServerOptions, bind_shards, tokio::TokioUdp};

  let addr: SocketAddr = std::env::args()
    .nth(1)
    .unwrap_or_else(|| "127.0.0.1:4433".to_owned())
    .parse()?;
  let sockets = bind_shards(addr, 1)?;
  let options = ServerOptions::new(build_tls_server())
    .with_extended_connect(true)
    .with_limits(Limits::server().with_datagram_buffer(64 * 1024));
  let (mut endpoint, drivers) = ServerEndpoint::new::<TokioUdp>(sockets, options)?;
  let handle = endpoint.handle();
  println!("udp_proxy listening on {}", endpoint.local_addr());

  let drvs: Vec<_> = drivers.into_iter().map(tokio::spawn).collect();
  let accept_task = tokio::spawn(async move {
    while let Some(mut conn) = endpoint.accept().await {
      tokio::spawn(async move {
        while let Ok(Some(exchange)) = conn.next_request().await {
          tokio::spawn(handle_exchange::<tokio::net::UdpSocket>(exchange));
        }
      });
    }
  });

  tokio::signal::ctrl_c().await?;
  let left = handle.shutdown(Some(Duration::from_secs(5))).await;
  println!("stopped, {left} connections remained");
  let _ = accept_task.await;
  for drv in drvs {
    let _ = drv.await;
  }
  Ok(())
}
