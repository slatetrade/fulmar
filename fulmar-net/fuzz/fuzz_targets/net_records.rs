//! Fuzz: a stream with TLS whose peer is plain rustls. The peer's bytes come in any pieces, and
//! some are changed on their way. Whoever has the stream does what it likes, in any order.
//!
//! The stream may refuse, with a typed error. It never panics, and never hands out a byte that the
//! peer did not seal, or one out of its order. It never says that the peer has read less than it
//! could. It throws no input away while our side is open, and sends nothing after an abort.
#![no_main]

#[path = "../../src/tls/testing.rs"]
mod testing;

use agnostic_net::{Net, tokio};
use fulmar_net::{ConnectInfo, ErrorKind, NetStream, TlsClient, TlsServer};
use fulmar_tls::harness::peer;
use libfuzzer_sys::{
  arbitrary::{Result, Unstructured},
  fuzz_target,
};
use std::{
  future::Future,
  io::IoSlice,
  pin::pin,
  sync::{Arc, LazyLock},
  task::{Context, Poll, Waker},
};
use testing::{Link, Suite, data, suites};

/// No socket is behind it. The type only says of which runtime one would be.
type Stream = NetStream<<tokio::Net as Net>::TcpStream>;

/// Our suite and the peer's: the same, but every second peer puts empty records between the others,
/// and pads. rustls asks for suites that live for ever, so they are made once.
static SUITES: LazyLock<Vec<(Suite, Suite)>> = LazyLock::new(|| {
  let both = |suite: Suite| {
    let noisy = Suite {
      provider: peer::chatty(&suite.provider),
      ..suite.clone()
    };
    [(suite.clone(), suite.clone()), (suite, noisy)]
  };
  suites().into_iter().flat_map(both).collect()
});

fuzz_target!(|data: &[u8]| {
  let _ = run(&mut Unstructured::new(data));
});

fn context() -> Context<'static> {
  Context::from_waker(Waker::noop())
}

fn run(u: &mut Unstructured<'_>) -> Result<()> {
  let (ours, theirs) = u.choose(&SUITES)?;
  let link = Link::new();
  link.cut_reads(&pieces(u)?, true);
  link.cut_writes(&pieces(u)?, true);
  let mut edits = u.int_in_range(0..=2)?;
  let is_client = u.arbitrary()?;

  let provider = theirs.provider.clone();
  let mut peer = if is_client {
    testing::server(peer::server_config(provider, &[64]).unwrap())
  } else {
    testing::client(peer::client_config(provider).unwrap(), peer::server_name())
  };
  let handshake = async {
    let stream = Stream::boxed(link.clone(), ConnectInfo::new(None));
    let provider = ours.provider.clone();
    if is_client {
      let config = peer::client_config(provider).unwrap();
      let client = TlsClient::from_config(Arc::new(config));
      client.connect(stream, "127.0.0.1", &[]).await
    } else {
      let config = peer::server_config(provider, &[64]).unwrap();
      let server = TlsServer::from_config(config, &[]).unwrap();
      server.accept(stream).await
    }
  };
  let mut handshake = pin!(handshake);
  let mut turns = 0;
  let mut stream = loop {
    let polled = handshake.as_mut().poll(&mut context());
    carry(peer.read(&link.take_sent()), &mut edits, u, &link)?;
    match polled {
      Poll::Ready(Ok(stream)) => break stream,
      Poll::Ready(Err(_)) => return Ok(()),
      Poll::Pending => {}
    }
    turns += 1;
    if turns == 3_000 {
      // Something was lost, and one side waits for it.
      return Ok(());
    }
  };

  let cx = &mut context();
  let (mut said, mut got, mut written) = (Vec::new(), Vec::new(), Vec::new());
  let mut has_closed = false;
  // Ours is over with a shutdown, an abort, or a write that fails. The transport never does.
  let (mut is_open, mut is_aborted) = (true, false);
  for seed in 0..300 {
    if u.is_empty() {
      break;
    }
    match u.int_in_range(0..=13)? {
      0 | 1 if !has_closed && peer.error().is_none() => {
        let bytes = data(seed, u.int_in_range(0..=5_000)?);
        said.extend_from_slice(&bytes);
        carry(peer.write(&bytes), &mut edits, u, &link)?;
      }
      2 if !has_closed && peer.error().is_none() => {
        carry(peer.refresh_keys(), &mut edits, u, &link)?;
      }
      3 if !has_closed && peer.error().is_none() => {
        has_closed = true;
        carry(peer.close(), &mut edits, u, &link)?;
        if u.arbitrary()? {
          link.end();
        }
      }
      4 | 5 => {
        let before = stream.filled().len();
        let room = u.int_in_range(1..=80_000)?;
        if let Poll::Ready(Ok(new)) = stream.poll_fill(cx, room) {
          assert_eq!(stream.filled().len(), before + new);
        }
      }
      6 => {
        let len = u.int_in_range(0..=stream.filled().len())?;
        got.extend_from_slice(&stream.filled()[..len]);
        stream.consume(len);
      }
      7 => {
        let mut into = vec![0; u.int_in_range(0..=5_000)?];
        if let Poll::Ready(Ok(read)) = stream.poll_read(cx, &mut into) {
          got.extend_from_slice(&into[..read]);
        }
      }
      8 => stream.settle(),
      9 => {
        let bytes = data(!seed, u.int_in_range(0..=80_000)?);
        match stream.poll_write(cx, &[IoSlice::new(&bytes)]) {
          Poll::Ready(Ok(taken)) => written.extend_from_slice(&bytes[..taken]),
          Poll::Ready(Err(_)) => is_open = false,
          Poll::Pending => {}
        }
      }
      10 => drop(stream.poll_flush(cx)),
      11 if u.ratio(1, 8)? => {
        is_open = false;
        drop(stream.poll_shutdown(cx));
      }
      12 => {
        let before = stream.filled().len();
        let discard = stream.poll_discard(cx);
        let is_fault =
          matches!(discard, Poll::Ready(Err(error)) if error.kind() == ErrorKind::Internal);
        assert_eq!(is_fault, is_open);
        assert!(!is_open || stream.filled().len() == before);
      }
      13 if u.ratio(1, 8)? => {
        (is_open, is_aborted) = (false, true);
        stream.abort();
      }
      _ => {}
    }

    assert!(said.starts_with(&got));
    assert!(said[got.len()..].starts_with(stream.filled()));
    let sent = link.take_sent();
    assert!(!is_aborted || sent.is_empty());
    carry(peer.read(&sent), &mut edits, u, &link)?;
    assert!(written.starts_with(peer.opened()));
    let progress = stream.progress();
    assert_eq!(progress.taken(), written.len() as u64);
    assert!(peer.opened().len() as u64 <= progress.exposed());
    assert!(progress.exposed() <= progress.taken());
    let is_all_out = progress.exposed() == progress.taken();
    assert!(is_aborted || stream.waiting() != 0 || is_all_out);
  }
  Ok(())
}

/// How one direction is cut, over and over. A piece of 0 bytes is a `Pending`.
fn pieces(u: &mut Unstructured<'_>) -> Result<Vec<usize>> {
  let mut pieces = vec![u.int_in_range(1..=20_000)?];
  for _ in 0..u.int_in_range(0..=5)? {
    pieces.push(u.int_in_range(0..=3_000)?);
  }
  Ok(pieces)
}

/// Takes the peer's bytes to the stream, and changes some of them as long as `edits` lasts.
fn carry(
  mut wire: Vec<u8>,
  edits: &mut usize,
  u: &mut Unstructured<'_>,
  link: &Link,
) -> Result<()> {
  if *edits != 0 && !wire.is_empty() && u.ratio(1, 4)? {
    *edits -= 1;
    edit(&mut wire, u)?;
  }
  link.deliver(&wire);
  Ok(())
}

/// Changes, loses, inserts or repeats some bytes.
fn edit(wire: &mut Vec<u8>, u: &mut Unstructured<'_>) -> Result<()> {
  let at = u.choose_index(wire.len())?;
  let end = (at + u.int_in_range(1..=64)?).min(wire.len());
  match u.int_in_range(0..=4)? {
    0 => wire[at] ^= u.int_in_range(1..=255)?,
    1 => wire.truncate(at),
    2 => drop(wire.drain(at..end)),
    3 => {
      let bytes = u.bytes(u.len().min(end - at))?.to_vec();
      drop(wire.splice(at..at, bytes));
    }
    _ => {
      let again = wire[at..end].to_vec();
      drop(wire.splice(at..at, again));
    }
  }
  Ok(())
}
