//! What an answer of 500 KB costs over TLS, when 64 KiB of it or more arrive at a time: a few
//! reads, hardly a byte that moves twice, and no block of the heap.
#![cfg(all(
  feature = "tokio",
  any(feature = "tls-aws-lc-rs", feature = "tls-ring")
))]

#[path = "../../fulmar-proto/tests/common/mod.rs"]
mod common;
#[path = "../src/tls/testing.rs"]
mod testing;

use agnostic_net::{Net, tokio};
use fulmar_net::{ConnectInfo, NetStream, TlsClient};
use fulmar_tls::harness::peer;
use std::{
  future::Future,
  pin::pin,
  sync::Arc,
  task::{Context, Poll, Waker},
};
use testing::{Link, Peer, Suite, data, suites};

/// No socket is behind it. The type only says of which runtime one would be.
type Stream = NetStream<<tokio::Net as Net>::TcpStream>;

const LEN: usize = 500_000;

/// The size of the buffers that a thread lends to its connections.
const WINDOW: usize = 68 * 1024;

fn context() -> Context<'static> {
  Context::from_waker(Waker::noop())
}

/// A client that has finished its handshake, and has nothing in its hands.
fn connected(suite: &Suite) -> (Stream, Link, Box<dyn Peer>) {
  let link = Link::new();
  let config = peer::server_config(suite.provider.clone(), &[64]).unwrap();
  let mut server = testing::server(config);
  let config = peer::client_config(suite.provider.clone()).unwrap();
  let client = TlsClient::from_config(Arc::new(config));
  let stream = Stream::boxed(link.clone(), ConnectInfo::new(None));
  let mut connecting = pin!(client.connect(stream, "127.0.0.1", &[]));
  let mut stream = loop {
    let polled = connecting.as_mut().poll(&mut context());
    link.deliver(&server.read(&link.take_sent()));
    if let Poll::Ready(done) = polled {
      break done.unwrap();
    }
  };
  // The session tickets.
  let fill = stream.poll_fill(&mut context(), usize::MAX);
  assert!(fill.is_pending());
  stream.settle();
  (stream, link, server)
}

/// How whoever has the stream takes the answer.
#[derive(Debug, Clone, Copy)]
enum How {
  /// It looks at the bytes where they are, and lets them go.
  Lent,
  /// It has memory for all of it.
  Read,
}

fn receive(stream: &mut Stream, how: How, into: &mut [u8]) {
  let cx = &mut context();
  let mut got = 0;
  while got < LEN {
    got += match how {
      How::Lent => {
        let Poll::Ready(Ok(new)) = stream.poll_fill(cx, usize::MAX) else {
          panic!("nothing after {got} bytes");
        };
        into[got..got + new].copy_from_slice(stream.filled());
        stream.consume(new);
        new
      }
      How::Read => {
        let Poll::Ready(Ok(read)) = stream.poll_read(cx, &mut into[got..]) else {
          panic!("nothing after {got} bytes");
        };
        read
      }
    };
  }
}

#[test]
fn five_hundred_kilobytes() {
  let answer = data(1, LEN);
  let mut into = vec![0; LEN];
  for suite in suites() {
    for how in [How::Lent, How::Read] {
      for piece in [64 * 1024, 128 * 1024, 1024 * 1024] {
        // The first connection leaves the thread its buffer, and the second is measured.
        for is_warm in [false, true] {
          let (mut stream, link, mut server) = connected(&suite);
          link.cut_reads(&[piece], true);
          link.deliver(&server.write(&answer));
          link.reserve_reads(1_000);
          into.fill(0);
          let (blocks, ()) = common::allocations(|| receive(&mut stream, how, &mut into));
          assert!(into == answer);
          stream.settle();
          if !is_warm {
            continue;
          }

          let reads = link.take_reads();
          let case = format!("{how:?} with {piece} bytes at a time: {reads:?}");
          assert_eq!(blocks, 0, "{case}");
          assert!(reads.len() <= 40, "{case}");
          // The window is empty before the first read, so that begins at the buffer's front. Where a
          // read does not go on behind the one before it, the rest has moved to the front.
          let front = reads[0].0;
          let mut next = front;
          let mut moved = 0;
          for (at, len) in reads {
            assert!((front..front + WINDOW).contains(&at), "{case}");
            if at != next {
              moved += at - front;
            }
            next = at + len;
          }
          assert!(moved * 5 <= LEN, "{moved} bytes have moved, {case}");
        }
      }
    }
  }
}
