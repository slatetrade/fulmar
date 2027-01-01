//! How a stream ends, on either side.

use super::*;
use crate::InputEnd;
use futures_util::AsyncRead;
use std::{io, pin::Pin};

/// The transport stalls inside the first record, and comes back after the abort. What waited is the
/// rest of a request that may go out over another connection already.
#[test]
fn nothing_follows_an_abort() {
  for suite in suites() {
    for role in ROLES {
      let Connected {
        mut stream,
        link,
        mut peer,
      } = connected(role, &suite);
      let before = stream.progress();
      link.cut_writes(&[100, 0], false);
      assert_eq!(done(poll_write(&mut stream, &data(1, 1_000))), 1_000);
      assert!(stream.waiting() > 900);
      stream.abort();

      let cx = &mut context();
      let mut into = [0; 9];
      let errors = [
        failed(poll_write(&mut stream, b"more")),
        failed(stream.poll_flush(cx)),
        failed(stream.poll_shutdown(cx)),
        failed(poll_fill(&mut stream)),
        failed(stream.poll_read(cx, &mut into)),
        failed(stream.poll_discard(cx)),
      ];
      assert!(errors.iter().all(|error| error.kind() == ErrorKind::Closed));
      assert_eq!(stream.waiting(), 0);
      assert!(stream.filled().is_empty());
      // The peer cannot have read a byte, and the counts go on saying so.
      let after = stream.progress();
      assert_eq!(after.taken(), before.taken() + 1_000);
      assert_eq!(after.exposed(), before.exposed());
      assert_eq!(after.wire(), before.wire() + 100);
      stream.settle();
      drop(stream);

      let sent = link.take_sent();
      assert_eq!(sent.len(), 100);
      assert!(!link.is_shut());
      peer.read(&sent);
      assert!(peer.opened().is_empty() && !peer.is_closed());
      assert_eq!(peer.error(), None);
    }
  }
}

/// rustls answers a bad record after our end too, and by then the transport may be shut.
#[test]
fn nothing_follows_our_closure_alert() {
  for suite in suites() {
    for role in ROLES {
      for is_stuck in [false, true] {
        let Connected {
          mut stream,
          link,
          mut peer,
        } = connected(role, &suite);
        let cx = &mut context();
        let alert = 2 + 5 + 16_384 - stream.record_plaintext().unwrap().get();
        link.set_stuck(is_stuck);
        assert_eq!(stream.poll_shutdown(cx).is_pending(), is_stuck);

        let mut bad = peer.write(b"word");
        *bad.last_mut().unwrap() ^= 1;
        link.deliver(&bad);
        assert_eq!(failed(poll_fill(&mut stream)).kind(), ErrorKind::Tls);

        link.set_stuck(false);
        done(stream.poll_shutdown(cx));
        let sent = link.take_sent();
        assert_eq!(sent.len(), alert);
        peer.read(&sent);
        assert!(peer.is_closed());
        assert_eq!(peer.error(), None);
      }
    }
  }
}

#[test]
fn shutdown_and_discard() {
  for suite in suites() {
    for role in ROLES {
      let Connected {
        mut stream,
        link,
        mut peer,
      } = connected(role, &suite);
      let cx = &mut context();
      let alert = 2 + 5 + 16_384 - stream.record_plaintext().unwrap().get();
      let last = data(1, 40_000);
      link.set_stuck(true);
      assert_eq!(done(poll_write(&mut stream, &last)), 40_000);
      let waiting = stream.waiting();
      for _ in 0..3 {
        assert!(stream.poll_shutdown(cx).is_pending());
        assert_eq!(stream.waiting(), waiting + alert);
      }
      assert_eq!(
        failed(poll_write(&mut stream, b"x")).kind(),
        ErrorKind::Closed
      );

      // The alert goes with the last record, in one send.
      link.take_write_lens();
      link.set_stuck(false);
      for _ in 0..2 {
        done(stream.poll_shutdown(cx));
        assert!(link.is_shut());
      }
      assert_eq!(link.take_write_lens(), [waiting + alert]);
      peer.read(&link.take_sent());
      assert!(peer.opened() == last && peer.is_closed());

      // The peer goes on, and the first of these is opened. Then nothing is, and what comes is
      // counted as it is on the wire.
      assert!(poll_fill(&mut stream).is_pending());
      let sealed: Vec<_> = (0..3).map(|_| peer.write(&[b'x'; 500])).collect();
      link.deliver(&sealed[..2].concat());
      assert_eq!(done(poll_fill(&mut stream)), 500);
      // The plaintext that nobody has consumed, the tag behind it, and the second record.
      let first = done(stream.poll_discard(cx));
      let least = 500 + sealed[1].len();
      assert!((least..sealed[0].len() + sealed[1].len()).contains(&first));
      assert!(stream.filled().is_empty());
      assert!(stream.poll_discard(cx).is_pending());
      link.deliver(&sealed[2]);
      assert_eq!(done(stream.poll_discard(cx)), sealed[2].len());
      link.end();
      for _ in 0..2 {
        assert_eq!(done(stream.poll_discard(cx)), 0);
      }
      assert!(stream.filled().is_empty());
      assert!(link.take_sent().is_empty());
      // Nobody has seen how TLS ended.
      assert_eq!(stream.input_end(), None);
    }
  }
}

/// Nothing is thrown away before our own end, on no stream: a driver that has the order wrong hears of
/// it without TLS too. The right order works then, and over TLS the alert is in front of the FIN.
#[test]
fn a_discard_before_our_end_is_a_fault() {
  fn in_order(stream: &mut Stream, link: &Link) {
    let cx = &mut context();
    link.deliver(b"more");
    for _ in 0..2 {
      let error = failed(stream.poll_discard(cx));
      assert_eq!(error.kind(), ErrorKind::Internal);
    }
    assert_eq!(stream.filled(), b"said");
    assert!(!link.is_shut());
    done(stream.poll_shutdown(cx));
    assert!(link.is_shut());
    // What was read and not consumed, with the tag behind it if there is one. Then the rest.
    assert!(done(stream.poll_discard(cx)) >= 4);
    assert_eq!(done(stream.poll_discard(cx)), 4);
  }

  let link = Link::new();
  let mut stream = over(&link);
  link.deliver(b"said");
  assert_eq!(done(poll_fill(&mut stream)), 4);
  in_order(&mut stream, &link);

  for suite in suites() {
    for role in ROLES {
      let Connected {
        mut stream,
        link,
        mut peer,
      } = connected(role, &suite);
      link.deliver(&peer.write(b"said"));
      assert_eq!(done(poll_fill(&mut stream)), 4);
      in_order(&mut stream, &link);
      peer.read(&link.take_sent());
      assert!(peer.is_closed());
    }
  }
}

/// Whoever reads through `AsyncRead` cannot ask how the input has ended. So a stream that was cut
/// does not end like one that is whole, neither there nor for a stream that is made over it.
#[test]
fn a_cut_stream_has_no_quiet_end() {
  let read = |stream: &mut Stream| {
    let mut into = [0; 9];
    match AsyncRead::poll_read(Pin::new(stream), &mut context(), &mut into) {
      Poll::Ready(read) => read.map_err(|error| error.kind()),
      Poll::Pending => panic!("nothing yet"),
    }
  };
  for suite in suites() {
    for role in ROLES {
      for (closes, end) in [(true, Ok(0)), (false, Err(io::ErrorKind::UnexpectedEof))] {
        let said = || {
          let Connected {
            stream,
            link,
            mut peer,
          } = connected(role, &suite);
          link.deliver(&peer.write(b"said"));
          if closes {
            link.deliver(&peer.close());
          }
          link.end();
          stream
        };

        let mut stream = said();
        assert_eq!(read(&mut stream), Ok(4));
        assert_eq!([read(&mut stream), read(&mut stream)], [end, end]);

        let mut above: Stream = NetStream::boxed(said(), ConnectInfo::new(None));
        assert_eq!(done(poll_fill(&mut above)), 4);
        for _ in 0..2 {
          match poll_fill(&mut above) {
            Poll::Ready(Ok(0)) => assert!(closes),
            fill => {
              assert!(!closes);
              assert_eq!(failed(fill).kind(), ErrorKind::Closed);
            }
          }
        }
        let above_end = closes.then_some(InputEnd::Clean);
        assert_eq!(above.input_end(), above_end);
      }
    }
  }
}

#[cfg(any(feature = "tokio", feature = "smol"))]
mod loopback {
  use super::*;
  use crate::{Acceptor, AcceptorOptions, DialOptions, Dialer, Origin};
  use agnostic_net::{Net, TcpListener as _};
  use std::{
    io::{Read, Write},
    net::{Shutdown, SocketAddr, TcpListener},
    thread,
  };

  /// What the peer does at its end.
  #[derive(Debug, Clone, Copy)]
  enum Ending {
    /// A closure alert, and a FIN.
    Alert,
    /// A FIN alone.
    Fin,
    Reset,
    /// A closure alert, and bytes behind it.
    AlertAndMore,
  }

  /// The peer's part, on a thread of its own. It waits for a word from us, says 10,000 bytes, and
  /// ends.
  fn play(mut socket: std::net::TcpStream, mut peer: Box<dyn Peer>, ending: Ending) {
    let limit = Some(Duration::from_secs(20));
    socket.set_read_timeout(limit).unwrap();
    socket.set_write_timeout(limit).unwrap();
    socket.write_all(&peer.read(&[])).unwrap();
    let mut buffer = [0; 4_096];
    while peer.opened() != b"go" {
      let read = socket.read(&mut buffer).unwrap();
      assert_ne!(read, 0);
      let answer = peer.read(&buffer[..read]);
      assert_eq!(peer.error(), None);
      socket.write_all(&answer).unwrap();
    }

    let mut last = peer.write(&data(1, 10_000));
    if matches!(ending, Ending::Alert | Ending::AlertAndMore) {
      last.extend(peer.close());
    }
    if matches!(ending, Ending::AlertAndMore) {
      last.extend_from_slice(&[0x17; 100]);
    }
    socket.write_all(&last).unwrap();
    if matches!(ending, Ending::Reset) {
      let socket = socket2::SockRef::from(&socket);
      socket.set_linger(Some(Duration::ZERO)).unwrap();
      return;
    }
    socket.shutdown(Shutdown::Write).unwrap();
    // The other side ends in good order, whatever this one has done.
    loop {
      match socket.read(&mut buffer).unwrap() {
        0 => break,
        read => drop(peer.read(&buffer[..read])),
      }
    }
    assert!(peer.is_closed());
  }

  /// A stream with TLS over a socket, and the thread at its other end.
  async fn open<N: Net>(
    role: Role,
    version: &Suite,
    authority: &Authority,
    ending: Ending,
  ) -> (NetStream<N::TcpStream>, thread::JoinHandle<()>) {
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();
    let certified = authority.issue("127.0.0.1");
    match role {
      Role::Client => {
        let listener = TcpListener::bind(any).unwrap();
        let origin = format!("https://{}/", listener.local_addr().unwrap());
        let server = testing::server(showing(&version.provider, certified));
        let peer = thread::spawn(move || play(listener.accept().unwrap().0, server, ending));

        let client = TlsClient::from_config(Arc::new(trusting(&version.provider, authority)));
        let options = DialOptions::new()
          .with_tls(client)
          .with_peer_certificates(true);
        let dialer = Dialer::<N>::new(options).unwrap();
        let origin = Origin::parse(&origin).unwrap();
        let stream = dialer.dial(&origin, &[Version::Http11]).await.unwrap();
        let tls = stream.info().tls().unwrap();
        assert_eq!(tls.peer_certificates().len(), 1);
        (stream, peer)
      }
      Role::Server => {
        let listener = N::TcpListener::bind(any).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let name = ServerName::try_from("127.0.0.1").unwrap();
        let client = testing::client(trusting(&version.provider, authority), name);
        let socket = std::net::TcpStream::connect(addr).unwrap();
        let peer = thread::spawn(move || play(socket, client, ending));

        let server = TlsServer::from_config(showing(&version.provider, certified), &[]).unwrap();
        let options = AcceptorOptions::new().with_tls(server);
        let acceptor = Acceptor::<N>::new(options).unwrap();
        let (tcp, _) = listener.accept().await.unwrap();
        (acceptor.accept(tcp).await.unwrap(), peer)
      }
    }
  }

  async fn ends<N: Net>() {
    let authority = Authority::new("fulmar's tests");
    let endings = [
      (Ending::Alert, Some(InputEnd::Clean)),
      (Ending::Fin, Some(InputEnd::Truncated)),
      (Ending::Reset, None),
      (Ending::AlertAndMore, Some(InputEnd::Clean)),
    ];
    for version in versions() {
      for role in ROLES {
        for (ending, end) in endings {
          let (mut stream, peer) = open::<N>(role, &version, &authority, ending).await;
          let info = stream.info().clone();
          assert!(info.peer().is_some() && info.local().is_some());
          let is_tls13 = info.tls().unwrap().version() == TlsVersion::Tls13;
          assert_eq!(is_tls13, version.is_tls13);

          let parts = [IoSlice::new(b"go")];
          let taken = poll_fn(|cx| stream.poll_write(cx, &parts)).await;
          assert_eq!(taken.unwrap(), 2);
          poll_fn(|cx| stream.poll_flush(cx)).await.unwrap();

          let mut got = Vec::new();
          let mut into = vec![0; 3_000];
          let last = loop {
            match poll_fn(|cx| stream.poll_read(cx, &mut into)).await {
              Ok(0) => break None,
              Ok(read) => got.extend_from_slice(&into[..read]),
              Err(error) => break Some(error.kind()),
            }
          };
          assert_eq!(stream.input_end(), end, "{role:?} {ending:?}");
          if end.is_none() {
            // A reset can overtake the data.
            assert_eq!(last, Some(ErrorKind::Closed));
            assert!(data(1, 10_000).starts_with(&got));
          } else {
            assert_eq!(last, None);
            assert!(got == data(1, 10_000), "{} bytes", got.len());
            poll_fn(|cx| stream.poll_shutdown(cx)).await.unwrap();
            while poll_fn(|cx| stream.poll_discard(cx)).await.unwrap() != 0 {}
          }
          drop(stream);
          peer.join().unwrap();
        }
      }
    }
  }

  async fn fatal_read_wakes_waiting_writer<N: Net>() {
    use agnostic_lite::RuntimeLite as _;
    use futures_util::{
      future::{Either, select},
      io::{AsyncReadExt as _, AsyncWriteExt as _},
    };
    use std::sync::{
      Mutex,
      atomic::{AtomicUsize, Ordering},
      mpsc,
    };

    struct DoneFlag(Mutex<(bool, Option<Waker>)>);
    impl DoneFlag {
      fn new() -> Arc<Self> {
        Arc::new(Self(Mutex::new((false, None))))
      }
      fn trigger(&self) {
        let waker = {
          let mut g = self.0.lock().unwrap();
          g.0 = true;
          g.1.take()
        };
        if let Some(w) = waker {
          w.wake();
        }
      }
      async fn wait(&self) {
        poll_fn(|cx| {
          let mut g = self.0.lock().unwrap();
          if g.0 {
            Poll::Ready(())
          } else {
            g.1 = Some(cx.waker().clone());
            Poll::Pending
          }
        })
        .await;
      }
    }

    let authority = Authority::new("fulmar's tests");
    let any: SocketAddr = "127.0.0.1:0".parse().unwrap();

    for version in versions() {
      let certified = authority.issue("127.0.0.1");
      let listener = TcpListener::bind(any).unwrap();
      let origin = format!("https://{}/", listener.local_addr().unwrap());
      let mut server = testing::server(showing(&version.provider, certified));

      let (peer_ready_tx, peer_ready_rx) = mpsc::channel::<()>();
      let (writer_stalled_tx, writer_stalled_rx) = mpsc::channel::<()>();
      let (reader_done_tx, reader_done_rx) = mpsc::channel::<()>();

      let peer = thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        let limit = Some(Duration::from_secs(20));
        socket.set_read_timeout(limit).unwrap();
        socket.set_write_timeout(limit).unwrap();
        let _ = socket2::SockRef::from(&socket).set_recv_buffer_size(16 * 1024);

        socket.write_all(&server.read(&[])).unwrap();
        let mut buffer = [0; 4_096];
        while server.opened() != b"go" {
          let read = socket.read(&mut buffer).unwrap();
          assert_ne!(read, 0);
          let answer = server.read(&buffer[..read]);
          assert_eq!(server.error(), None);
          socket.write_all(&answer).unwrap();
        }
        let _ = peer_ready_tx.send(());

        // Stop reading completely until the client writer is blocked on the full send buffer.
        if writer_stalled_rx
          .recv_timeout(Duration::from_secs(10))
          .is_err()
        {
          return;
        }
        let mut bad = server.write(b"corrupt");
        *bad.last_mut().unwrap() ^= 1;
        let _ = socket.write_all(&bad);

        // Wait until the client reader has observed the TLS error and exited, then reset the socket.
        let _ = reader_done_rx.recv_timeout(Duration::from_secs(5));
        thread::sleep(Duration::from_millis(50));
        let _ = socket2::SockRef::from(&socket).set_linger(Some(Duration::ZERO));
        drop(socket);
      });

      let client = TlsClient::from_config(Arc::new(trusting(&version.provider, &authority)));
      let dialer = Dialer::<N>::new(DialOptions::new().with_tls(client)).unwrap();
      let origin = Origin::parse(&origin).unwrap();
      let mut stream = dialer.dial(&origin, &[Version::Http11]).await.unwrap();

      let parts = [IoSlice::new(b"go")];
      assert_eq!(
        poll_fn(|cx| stream.poll_write(cx, &parts)).await.unwrap(),
        2
      );
      poll_fn(|cx| stream.poll_flush(cx)).await.unwrap();

      while peer_ready_rx.try_recv().is_err() {
        N::Runtime::sleep(Duration::from_millis(5)).await;
      }

      let (mut reader, mut writer) = stream.split();
      let written = Arc::new(AtomicUsize::new(0));
      let writer_done = DoneFlag::new();
      let reader_done = DoneFlag::new();

      let written_w = Arc::clone(&written);
      let writer_done_w = Arc::clone(&writer_done);
      N::Runtime::spawn_detach(async move {
        let chunk = vec![0x5Au8; 16 * 1024];
        while writer.write_all(&chunk).await.is_ok() {
          written_w.fetch_add(chunk.len(), Ordering::Release);
        }
        writer_done_w.trigger();
      });

      let reader_done_r = Arc::clone(&reader_done);
      N::Runtime::spawn_detach(async move {
        let mut buf = [0u8; 64];
        let res = reader.read(&mut buf).await;
        assert!(res.is_err(), "expected TLS error on damaged record");
        let _ = reader_done_tx.send(());
        reader_done_r.trigger();
      });

      // Wait until the writer has filled the send buffer and stalled in `Poll::Pending`.
      let mut last = 0usize;
      let mut stable_ms = 0u64;
      let mut waited_ms = 0u64;
      while waited_ms < 5_000 {
        N::Runtime::sleep(Duration::from_millis(30)).await;
        waited_ms += 30;
        let cur = written.load(Ordering::Acquire);
        if cur > 0 && cur == last {
          stable_ms += 30;
          if stable_ms >= 150 {
            break;
          }
        } else {
          last = cur;
          stable_ms = 0;
        }
      }
      assert!(last > 0, "writer never wrote before stalling");
      let _ = writer_stalled_tx.send(());

      let read_ok = matches!(
        select(
          pin!(reader_done.wait()),
          pin!(N::Runtime::sleep(Duration::from_secs(5))),
        )
        .await,
        Either::Left(_)
      );
      assert!(read_ok, "reader task hung after damaged record");

      let write_ok = matches!(
        select(
          pin!(writer_done.wait()),
          pin!(N::Runtime::sleep(Duration::from_secs(5))),
        )
        .await,
        Either::Left(_)
      );
      let _ = peer.join();
      assert!(
        write_ok,
        "writer task hung after fatal read stole transport write waker"
      );
    }
  }

  #[cfg(feature = "tokio")]
  #[tokio::test]
  async fn the_end_of_a_stream_on_tokio() {
    ends::<agnostic_net::tokio::Net>().await;
  }

  #[cfg(feature = "smol")]
  #[test]
  fn the_end_of_a_stream_on_smol() {
    smol::block_on(ends::<agnostic_net::smol::Net>());
  }

  #[cfg(feature = "tokio")]
  #[tokio::test]
  async fn fatal_read_wakes_waiting_writer_on_tokio() {
    fatal_read_wakes_waiting_writer::<agnostic_net::tokio::Net>().await;
  }

  #[cfg(feature = "smol")]
  #[test]
  fn fatal_read_wakes_waiting_writer_on_smol() {
    smol::block_on(fatal_read_wakes_waiting_writer::<agnostic_net::smol::Net>());
  }
}

/// A fatal read error flushes its alert over the transport even while a writer owns write
/// readiness, so it must wake the waiting writer whether the transport stays stuck or drains.
#[test]
fn fatal_read_wakes_waiting_writer_unit() {
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::task::Wake;

  struct Counter(AtomicUsize);
  impl Wake for Counter {
    fn wake(self: Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
    fn wake_by_ref(self: &Arc<Self>) {
      self.0.fetch_add(1, Ordering::SeqCst);
    }
  }

  for suite in suites() {
    for role in ROLES {
      for is_stuck in [true, false] {
        let Connected {
          mut stream,
          link,
          mut peer,
        } = connected(role, &suite);
        let payload = data(1, 20_000);
        link.cut_writes(&[100, 0], false);
        assert_eq!(done(poll_write(&mut stream, &payload)), payload.len());
        assert!(stream.waiting() > 0);

        link.set_stuck(true);
        let write_woken = Arc::new(Counter(AtomicUsize::new(0)));
        let write_waker = Waker::from(Arc::clone(&write_woken));
        let mut write_cx = Context::from_waker(&write_waker);
        assert!(
          stream
            .poll_write(&mut write_cx, &[IoSlice::new(b"next")])
            .is_pending()
        );
        assert!(link.has_write_waker());

        link.set_stuck(is_stuck);
        let mut bad = peer.write(b"corrupt");
        *bad.last_mut().unwrap() ^= 1;
        link.deliver(&bad);

        let read_woken = Arc::new(Counter(AtomicUsize::new(0)));
        let read_waker = Waker::from(Arc::clone(&read_woken));
        let mut read_cx = Context::from_waker(&read_waker);
        let mut into = [0u8; 64];
        assert_eq!(
          failed(stream.poll_read(&mut read_cx, &mut into)).kind(),
          ErrorKind::Tls
        );
        assert!(
          write_woken.0.load(Ordering::SeqCst) >= 1,
          "fatal read alert must wake the waiting writer (is_stuck={is_stuck})"
        );
      }
    }
  }
}
