//! A stream with TLS, as whoever has it sees it.

#[path = "../../../fulmar-tls/tests/common/authority.rs"]
mod authority;
mod end;
mod handshake;
#[cfg(all(target_os = "linux", feature = "tokio"))]
mod openssl;
mod traffic;

use super::testing::{self, Link, Peer, ROLES, Role, Suite, data, suites, versions};
use super::*;
use crate::{ConnectInfo, testing::MockTcp};
use authority::{Authority, Certified};
use fulmar_tls::{SystemClock, harness::peer, rustls::crypto::CryptoProvider};
use std::{
  io::IoSlice,
  task::{Context, Waker},
};

/// A stream whose transport is a wire in memory. No socket of a runtime is behind it.
type Stream = NetStream<MockTcp>;

fn over(link: &Link) -> Stream {
  NetStream::boxed(link.clone(), ConnectInfo::new(None))
}

fn context() -> Context<'static> {
  Context::from_waker(Waker::noop())
}

/// Polls `future` to its end, and lets the peer answer in between.
fn meet<T>(future: impl Future<Output = T>, link: &Link, peer: &mut dyn Peer) -> T {
  let mut future = pin!(future);
  for _ in 0..100_000 {
    let polled = future.as_mut().poll(&mut context());
    link.deliver(&peer.read(&link.take_sent()));
    if let Poll::Ready(done) = polled {
      return done;
    }
  }
  panic!("it does not end");
}

/// The handshake of the side under test, with certificates that nobody checks.
async fn handshake(role: Role, suite: &Suite, link: &Link) -> Result<Stream, Error> {
  let provider = suite.provider.clone();
  match role {
    Role::Client => {
      let client = TlsClient::from_config(Arc::new(peer::client_config(provider).unwrap()));
      client.connect(over(link), "127.0.0.1", &[]).await
    }
    Role::Server => {
      let config = peer::server_config(provider, &[64]).unwrap();
      let server = TlsServer::from_config(config, &[]).unwrap();
      server.accept(over(link)).await
    }
  }
}

/// Whom that side talks to.
fn plain(role: Role, suite: &Suite) -> Box<dyn Peer> {
  let provider = suite.provider.clone();
  match role {
    Role::Client => testing::server(peer::server_config(provider, &[64]).unwrap()),
    Role::Server => testing::client(peer::client_config(provider).unwrap(), peer::server_name()),
  }
}

/// A stream under test after its handshake, its transport, and the other end.
struct Connected {
  stream: Stream,
  link: Link,
  peer: Box<dyn Peer>,
}

fn connected(role: Role, suite: &Suite) -> Connected {
  let link = Link::new();
  let mut peer = plain(role, suite);
  let stream = meet(handshake(role, suite, &link), &link, &mut *peer);
  assert!(!peer.is_handshaking());
  Connected {
    stream: stream.unwrap(),
    link,
    peer,
  }
}

/// A client that trusts `authority`, and nobody else.
fn trusting(provider: &CryptoProvider, authority: &Authority) -> ClientConfig {
  let provider = Arc::new(provider.clone());
  ClientConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_root_certificates(authority.roots())
    .with_no_client_auth()
    .unwrap()
}

/// A server that shows this certificate, and asks for none.
fn showing(provider: &CryptoProvider, (identity, key): Certified) -> ServerConfig {
  let provider = Arc::new(provider.clone());
  ServerConfig::builder_with_details(provider, Arc::new(SystemClock))
    .with_no_client_auth()
    .with_single_cert(identity, key)
    .unwrap()
}

/// What a call gives that is ready and has not failed.
fn done<T>(poll: Poll<Result<T, Error>>) -> T {
  match poll {
    Poll::Ready(result) => result.unwrap(),
    Poll::Pending => panic!("nothing yet"),
  }
}

/// How a call has failed.
fn failed<T>(poll: Poll<Result<T, Error>>) -> Error {
  match poll {
    Poll::Ready(Err(error)) => error,
    Poll::Ready(Ok(_)) => panic!("no error"),
    Poll::Pending => panic!("nothing yet"),
  }
}

fn poll_write(stream: &mut Stream, bytes: &[u8]) -> Poll<Result<usize, Error>> {
  stream.poll_write(&mut context(), &[IoSlice::new(bytes)])
}

fn poll_fill(stream: &mut Stream) -> Poll<Result<usize, Error>> {
  stream.poll_fill(&mut context(), usize::MAX)
}

#[test]
fn versions_have_names() {
  let both = [Version::H2, Version::Http11];
  let names: [&[u8]; 2] = [b"h2", b"http/1.1"];
  assert_eq!(protocols(&both).unwrap().as_slice(), names);
  assert_eq!(
    protocols(&[Version::H2, Version::H2, Version::Http11])
      .unwrap()
      .as_slice(),
    names
  );
  assert_eq!(protocols(&[]).unwrap().as_slice(), <[&[u8]; 0]>::default());
  assert!(protocols(&[Version::H2, Version::H3]).is_none());
  assert!(protocols(&[Version::Http10]).is_none());
  for (name, version) in names.into_iter().zip(both) {
    assert_eq!(version_of(name), Some(version));
  }
  assert_eq!(version_of(b"h3"), None);
}
