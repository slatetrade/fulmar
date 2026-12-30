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

/// Blocking byte streams and dialer over `std::net::TcpStream` with no async runtime.
#[cfg(feature = "blocking")]
#[cfg_attr(docsrs, doc(cfg(feature = "blocking")))]
pub mod blocking;
mod dial;
mod eyeballs;
mod options;
mod pool;
mod probe;
mod protocol;
mod proxy;
mod resolve;
mod stream;
#[cfg(test)]
mod testing;
mod timer;
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
mod tls;
mod watch;

pub use dial::{Acceptor, Dialer};
pub use eyeballs::{Eyeballs, Next};
pub use fulmar_proto::{
  ConnectInfo, Error, ErrorKind, InputEnd, OptionsError, Origin, Timeouts, Version,
};
/// The version of rustls that [`TlsClient::from_config`] and [`TlsServer::from_config`] take a
/// configuration of.
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
pub use fulmar_tls::rustls;
pub use options::{AcceptorOptions, DialOptions, Family, Keepalive, TcpOptions};
pub use pool::{ClientPool, Home, Lease, WeakClientPool};
pub use protocol::{Change, Established, Exclusive, Parking, Protocol, SharedConnection};
pub use proxy::{Forward, ProxyOptions};
pub use resolve::{Resolve, ServiceHint, SystemResolver};
pub use stream::{Duplex, NetStream, Progress};
pub use timer::LazyTimer;
#[cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))]
#[cfg_attr(docsrs, doc(cfg(any(feature = "tls-aws-lc-rs", feature = "tls-ring"))))]
pub use tls::{TlsClient, TlsServer};
pub use watch::Watch;

/// Internal diagnostic probes for stall investigation.
#[doc(hidden)]
pub mod __probe {
  pub use crate::probe::*;
}

/// Fuzzing hooks for the Sans-I/O `CONNECT` response parser.
#[cfg(fuzzing)]
#[doc(hidden)]
pub mod __fuzz_connect {
  pub use crate::proxy::connect::{Connect, Reply};
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::testing::{MockTcp, counting_waker};
  use std::{
    future::{Future, ready},
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
  };

  struct SecretResolver {
    secret: String,
  }

  impl Resolve for SecretResolver {
    fn resolve(
      &self,
      _host: &str,
      _port: u16,
    ) -> Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>> {
      let _ = &self.secret;
      Box::pin(ready(Ok(Vec::new())))
    }
  }

  #[test]
  fn debug_withholds_secrets() {
    let secret_bytes = b"SECRET-PAYLOAD-BYTES-999";
    let secret_host = "secret-target.internal.example";
    let secret_resolver = "SECRET-RESOLVER-TOKEN-777";

    let (tcp, state) = MockTcp::new(true);
    state.lock().unwrap().incoming.extend(secret_bytes);
    let mut stream = NetStream::plain(tcp, ConnectInfo::new(None));
    let (waker, _) = counting_waker();
    let mut cx = Context::from_waker(&waker);
    assert!(matches!(
      stream.poll_fill(&mut cx, secret_bytes.len()),
      Poll::Ready(Ok(n)) if n == secret_bytes.len()
    ));

    let stream_dbg = format!("{stream:?} {stream:#?}");
    assert!(!stream_dbg.contains("SECRET-PAYLOAD"));

    let hint = ServiceHint::new()
      .with_versions([Version::H3])
      .with_port(443)
      .with_target(secret_host)
      .with_addresses([SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 443))]);
    let hint_dbg = format!("{hint:?} {hint:#?}");
    assert!(!hint_dbg.contains(secret_host));

    let dial_opts = DialOptions::new().with_resolver(Arc::new(SecretResolver {
      secret: secret_resolver.to_owned(),
    }));
    let opts_dbg = format!("{dial_opts:?} {dial_opts:#?}");
    assert!(!opts_dbg.contains(secret_resolver));

    let eb = Eyeballs::new(
      [SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::new(192, 0, 2, 77),
        80,
      ))],
      Duration::from_millis(250),
      Instant::now(),
    );
    let eb_dbg = format!("{eb:?} {eb:#?}");
    assert!(!eb_dbg.contains("192.0.2.77"));

    #[cfg(feature = "tokio")]
    {
      let dialer = Dialer::<agnostic_net::tokio::Net>::new(dial_opts).unwrap();
      let dialer_dbg = format!("{dialer:?} {dialer:#?}");
      assert!(!dialer_dbg.contains(secret_resolver));

      let acceptor = Acceptor::<agnostic_net::tokio::Net>::new(AcceptorOptions::new()).unwrap();
      let _ = format!("{acceptor:?}");
    }
  }
}
