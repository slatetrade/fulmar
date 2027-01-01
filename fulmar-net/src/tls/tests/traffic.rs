//! How data goes out and comes in.

use super::*;
use crate::{testing::counting_waker, tls::testing::Random};
use fulmar_tls::rustls::{
  self,
  crypto::cipher::{OutboundPlain, Record, RecordEncrypter},
  enums::ContentType,
};
use std::{
  sync::{Mutex, atomic::Ordering},
  thread,
};

/// A full record has 16,384 bytes behind its header of five.
const RECORD: usize = 5 + 16_384;

#[test]
fn what_goes_into_one_send() {
  for suite in suites() {
    for role in ROLES {
      let Connected {
        mut stream,
        link,
        mut peer,
      } = connected(role, &suite);
      assert!(stream.is_write_vectored() && !stream.reads_directly());
      let record = stream.record_plaintext().unwrap().get();
      let overhead = RECORD - record;
      link.take_write_lens();

      // A head and a small body: one record, and one send.
      let parts = [b"head".as_slice(), b"", b"body"].map(IoSlice::new);
      assert_eq!(done(stream.poll_write(&mut context(), &parts)), 8);
      assert_eq!(link.take_write_lens(), [8 + overhead]);
      assert_eq!(stream.waiting(), 0);

      // A long body: no record is short but the last.
      let body = data(1, 1_000_000);
      let mut left = &body[..];
      while !left.is_empty() {
        let taken = done(poll_write(&mut stream, left));
        left = &left[taken..];
      }
      let sends = link.take_write_lens();
      let (last, full) = sends.split_last().unwrap();
      assert_eq!(full, [4 * RECORD; 15]);
      let rest = body.len() - 15 * 4 * record;
      assert_eq!(*last, rest + rest.div_ceil(record) * overhead);

      // A socket that takes nothing: one batch waits, and no more.
      link.set_stuck(true);
      let before = stream.progress();
      assert_eq!(done(poll_write(&mut stream, &body)), 4 * record);
      for _ in 0..3 {
        assert_eq!(stream.waiting(), 4 * RECORD);
        assert!(poll_write(&mut stream, &body).is_pending());
        assert!(stream.poll_flush(&mut context()).is_pending());
      }
      let after = stream.progress();
      assert_eq!(after.taken(), before.taken() + 4 * record as u64);
      assert_eq!(after.exposed(), before.exposed());
      assert_eq!(after.wire(), before.wire());
      link.set_stuck(false);
      done(stream.poll_flush(&mut context()));
      assert_eq!(link.take_write_lens(), [4 * RECORD]);
      let after = stream.progress();
      assert_eq!(after.exposed(), after.taken());

      // Of many small parts, the first 64.
      let parts = [IoSlice::new(b"x"); 70];
      assert_eq!(done(stream.poll_write(&mut context(), &parts)), 64);
      assert_eq!(link.take_write_lens(), [64 + overhead]);

      // Nothing is no record.
      assert_eq!(done(poll_write(&mut stream, b"")), 0);
      assert_eq!(done(stream.poll_write(&mut context(), &[])), 0);
      assert!(link.take_write_lens().is_empty());

      peer.read(&link.take_sent());
      let expected = [&b"headbody"[..], &body, &body[..4 * record], &[b'x'; 64]].concat();
      assert!(peer.opened() == expected);
    }
  }
}

/// The server's session tickets come after the handshake. They are no data, and a peer that sends
/// nothing else does not hold the thread.
#[test]
fn only_tickets_and_no_data() {
  for suite in suites().into_iter().filter(|suite| suite.is_tls13) {
    let Connected {
      mut stream,
      link,
      mut peer,
    } = connected(Role::Client, &suite);
    link.take_reads();
    link.cut_reads(&[10], true);
    let mut rounds = 0;
    loop {
      let (waker, woken) = counting_waker();
      let fill = stream.poll_fill(&mut Context::from_waker(&waker), usize::MAX);
      assert!(fill.is_pending());
      let reads = link.take_reads().len();
      if woken.load(Ordering::SeqCst) == 0 {
        // There is nothing left, and the transport wakes the task.
        assert!(reads < 4);
        break;
      }
      assert_eq!((reads, woken.load(Ordering::SeqCst)), (4, 1));
      rounds += 1;
    }
    assert!(rounds >= 3);

    link.cut_reads(&[], false);
    link.deliver(&peer.write(b"data"));
    assert_eq!(done(poll_fill(&mut stream)), 4);
    assert_eq!(stream.filled(), b"data");
  }
}

/// A peer can send data right behind the last flight of its handshake: a client under TLS 1.3, and a
/// server under TLS 1.2. The stream says so before it shows it, as with all other data.
#[test]
fn data_behind_the_last_flight() {
  for suite in suites() {
    let role = if suite.is_tls13 {
      Role::Server
    } else {
      Role::Client
    };
    let link = Link::new();
    let mut peer = plain(role, &suite);
    let mut shaking = pin!(handshake(role, &suite, &link));
    let mut has_said = false;
    let mut stream = loop {
      if let Poll::Ready(done) = shaking.as_mut().poll(&mut context()) {
        break done.unwrap();
      }
      let mut answer = peer.read(&link.take_sent());
      if !peer.is_handshaking() && !has_said {
        has_said = true;
        answer.extend(peer.write(b"early"));
      }
      link.deliver(&answer);
    };
    assert!(has_said);
    assert!(stream.filled().is_empty());
    assert_eq!(done(poll_fill(&mut stream)), 5);
    assert_eq!(stream.filled(), b"early");
  }
}

/// The encrypter of a server that asks for a new handshake after its first word: a HelloRequest, which
/// is four zeros (RFC 5246 §7.4.1.1). The first record that it seals is the server's Finished.
struct Asking {
  inner: Box<dyn RecordEncrypter>,
  seq: u64,
}

impl Asking {
  fn seal(
    &mut self,
    record: Record<OutboundPlain<'_>>,
    out: &mut Vec<u8>,
  ) -> Result<(), rustls::Error> {
    self.seq += 1;
    self.inner.encrypt(record, self.seq - 1, out)
  }
}

impl RecordEncrypter for Asking {
  fn encrypt(
    &mut self,
    record: Record<OutboundPlain<'_>>,
    _: u64,
    out: &mut Vec<u8>,
  ) -> Result<(), rustls::Error> {
    if self.seq == 2 {
      let request = OutboundPlain::from(&[0; 4]);
      let request = Record::new(ContentType::Handshake, record.version, request);
      self.seal(request, out)?;
    }
    self.seal(record, out)
  }

  fn encrypted_payload_len(&self, payload_len: usize) -> usize {
    self.inner.encrypted_payload_len(payload_len)
  }
}

/// rustls refuses a new handshake with a warning, and goes on reading. The warning goes out with the
/// call that has brought it, also if that call has something else to say: data, or the end.
#[test]
fn a_refusal_goes_out_at_once() {
  for suite in suites().into_iter().filter(|suite| !suite.is_tls13) {
    let asking = Suite {
      provider: peer::with_encrypter(&suite.provider, |inner, _| {
        Box::new(Asking { inner, seq: 0 })
      }),
      ..suite.clone()
    };
    for closes in [false, true] {
      let link = Link::new();
      let mut server = plain(Role::Client, &asking);
      let stream = meet(handshake(Role::Client, &suite, &link), &link, &mut *server);
      let mut stream = stream.unwrap();
      link.deliver(&server.write(b"first"));
      link.deliver(&if closes {
        server.close()
      } else {
        server.write(b"second")
      });
      assert_eq!(done(poll_fill(&mut stream)), 5);
      assert!(link.take_sent().is_empty());

      let second = done(poll_fill(&mut stream));
      assert_eq!(second, if closes { 0 } else { 6 });
      assert_eq!(stream.waiting(), 0);
      let warning = link.take_sent();
      let overhead = RECORD - stream.record_plaintext().unwrap().get();
      assert_eq!(warning.len(), 2 + overhead);
      server.read(&warning);
      assert_eq!(server.error(), None);
    }
  }
}

/// A write that waited and was dropped must not hold back a protocol record (such as a TLS 1.2
/// renegotiation warning alert) queued by the next read, and any waiting writer waker is woken.
#[test]
fn dropped_waiting_write_does_not_hold_back_protocol_record_on_read() {
  for suite in suites().into_iter().filter(|suite| !suite.is_tls13) {
    let asking = Suite {
      provider: peer::with_encrypter(&suite.provider, |inner, _| {
        Box::new(Asking { inner, seq: 0 })
      }),
      ..suite.clone()
    };
    let link = Link::new();
    let mut server = plain(Role::Client, &asking);
    let mut stream = meet(handshake(Role::Client, &suite, &link), &link, &mut *server).unwrap();

    // Start a write that stalls on the transport and drop the writer without polling it again.
    let payload = data(1, 20_000);
    link.cut_writes(&[100, 0], false);
    assert_eq!(done(poll_write(&mut stream, &payload)), payload.len());
    assert!(stream.waiting() > 0);
    link.set_stuck(true);
    let (write_waker, write_woken) = counting_waker();
    let mut write_cx = Context::from_waker(&write_waker);
    assert!(
      stream
        .poll_write(&mut write_cx, &[IoSlice::new(b"next")])
        .is_pending()
    );

    // Transport becomes writable again while the dropped writer never comes back.
    link.set_stuck(false);
    link.cut_writes(&[], false);

    // Server sends first plaintext record, then HelloRequest + second plaintext record.
    link.deliver(&server.write(b"first"));
    link.deliver(&server.write(b"second"));
    assert_eq!(done(poll_fill(&mut stream)), 5);

    // Opening the second record processes the HelloRequest and queues the warning alert; the read
    // must flush the queued bytes and the alert immediately and wake the saved writer waker.
    assert_eq!(done(poll_fill(&mut stream)), 6);
    assert_eq!(stream.waiting(), 0);
    assert!(
      write_woken.load(Ordering::SeqCst) >= 1,
      "flushing a protocol record during read must wake any saved write waker"
    );
    let sent = link.take_sent();
    assert!(!sent.is_empty());
    server.read(&sent);
    assert_eq!(server.opened(), payload);
    assert_eq!(server.error(), None);
  }
}

/// `room` limits a read, but a record is read to its end.
#[test]
fn a_read_has_room_for_a_record() {
  for suite in suites() {
    for role in ROLES {
      let Connected {
        mut stream,
        link,
        mut peer,
      } = connected(role, &suite);
      assert!(poll_fill(&mut stream).is_pending());
      stream.settle();
      link.take_reads();
      for _ in 0..3 {
        link.deliver(&peer.write(&[b'x'; 1_000]));
      }
      let error = failed(stream.poll_fill(&mut context(), 0));
      assert_eq!(error.kind(), ErrorKind::Internal);

      let wire = 1_000 + RECORD - stream.record_plaintext().unwrap().get();
      let lens = |link: &Link| -> Vec<_> {
        let reads = link.take_reads();
        reads.into_iter().map(|(_, len)| len).collect()
      };
      assert_eq!(done(stream.poll_fill(&mut context(), 1)), 1_000);
      // The header, and the rest of the record that it announces.
      assert_eq!(lens(&link), [5, wire - 5]);
      assert_eq!(done(stream.poll_fill(&mut context(), 3_000)), 1_000);
      assert_eq!(lens(&link), [2 * wire]);
      // The third record is here already.
      assert_eq!(done(stream.poll_fill(&mut context(), 1)), 1_000);
      assert!(lens(&link).is_empty());
      assert_eq!(stream.filled(), [b'x'; 3_000]);
    }
  }
}

/// A connection whose sides say their own numbers, and nothing else.
struct Talk {
  ours: u8,
  theirs: u8,
  connected: Connected,
  /// How much of what the peer has sent is not read yet.
  unread: usize,
  /// How much of what the peer has heard is checked.
  heard: usize,
}

impl Talk {
  fn go_on(&mut self, random: &mut Random) {
    let Connected { stream, link, peer } = &mut self.connected;
    if self.unread < 40_000 {
      let len = random.below(20_000);
      link.deliver(&peer.write(&vec![self.theirs; len]));
      self.unread += len;
    }
    link.cut_reads(&[1 + random.below(30_000), 0], true);
    link.cut_writes(&[1 + random.below(30_000), 0], true);

    for _ in 0..random.below(8) {
      let is_theirs = |bytes: &[u8]| bytes.iter().all(|byte| *byte == self.theirs);
      let mut into = [0; 700];
      let read = match random.below(3) {
        0 => stream.poll_read(&mut context(), &mut into),
        _ => poll_fill(stream).map_ok(|_| 0),
      };
      if let Poll::Ready(read) = read {
        let read = read.unwrap();
        assert!(is_theirs(&into[..read]));
        self.unread -= read;
      }
      assert!(is_theirs(stream.filled()));
      let len = random.below(stream.filled().len() + 1);
      stream.consume(len);
      self.unread -= len;
    }

    if let Poll::Ready(taken) = poll_write(stream, &vec![self.ours; random.below(20_000)]) {
      taken.unwrap();
    }
    peer.read(&link.take_sent());
    let opened = peer.opened();
    assert!(opened[self.heard..].iter().all(|byte| *byte == self.ours));
    self.heard = opened.len();
    if random.below(2) == 0 {
      stream.settle();
    }
  }
}

/// The threads lend their buffers to one connection after the other, and a connection that is not
/// settled takes one along to the next thread.
#[test]
fn one_connection_never_sees_another() {
  let suites = suites();
  let talks = (0..16).map(|number| {
    let role = ROLES[usize::from(number % 2)];
    Talk {
      ours: number,
      theirs: 100 + number,
      connected: connected(role, &suites[usize::from(number) % suites.len()]),
      unread: 0,
      heard: 0,
    }
  });
  let talks: Mutex<Vec<_>> = Mutex::new(talks.collect());
  thread::scope(|scope| {
    for seed in 1..=2 {
      let talks = &talks;
      scope.spawn(move || {
        let mut random = Random(seed);
        for _ in 0..2_000 {
          let mut talk = {
            let mut talks = talks.lock().unwrap();
            let at = random.below(talks.len());
            talks.swap_remove(at)
          };
          talk.go_on(&mut random);
          talks.lock().unwrap().push(talk);
        }
      });
    }
  });
  for talk in talks.into_inner().unwrap() {
    assert!(talk.heard > 100_000, "{} bytes", talk.heard);
  }
}

/// Reading on an established stream must not write or flush caller bytes that wait behind a
/// pending write. Otherwise a transport that tries the syscall before checking its reactor drains
/// the tail during the read poll and drops its write registration, leaving the writer without a
/// wakeup.
#[test]
fn a_read_does_not_drain_waiting_writes() {
  for suite in suites() {
    for role in ROLES {
      let Connected {
        mut stream,
        link,
        mut peer,
      } = connected(role, &suite);
      let payload = data(1, 20_000);
      link.cut_writes(&[100, 0], false);
      assert_eq!(done(poll_write(&mut stream, &payload)), payload.len());
      let waiting = stream.waiting();
      assert!(waiting > 0);

      // The writer polls until Pending and registers its write waker.
      link.set_stuck(true);
      let (write_waker, write_woken) = counting_waker();
      let mut write_cx = Context::from_waker(&write_waker);
      assert!(
        stream
          .poll_write(&mut write_cx, &[IoSlice::new(b"next")])
          .is_pending()
      );
      assert!(stream.poll_flush(&mut write_cx).is_pending());
      assert!(link.has_write_waker());
      link.take_write_lens();

      // The transport becomes writable before the reactor fires, and a read poll runs next.
      link.set_stuck(false);
      let (read_waker, _) = counting_waker();
      let mut read_cx = Context::from_waker(&read_waker);
      assert!(stream.poll_fill(&mut read_cx, usize::MAX).is_pending());
      let mut into = [0u8; 64];
      assert!(stream.poll_read(&mut read_cx, &mut into).is_pending());

      // The read polls must leave the waiting bytes and the write registration untouched.
      assert_eq!(stream.waiting(), waiting);
      assert!(link.take_write_lens().is_empty());
      assert!(link.has_write_waker());
      assert_eq!(write_woken.load(Ordering::SeqCst), 0);

      // Once the write waker fires, the write side drains the tail and sends the next chunk.
      link.take_write_waker().unwrap().wake();
      assert_eq!(write_woken.load(Ordering::SeqCst), 1);
      assert_eq!(
        done(stream.poll_write(&mut write_cx, &[IoSlice::new(b"next")])),
        4
      );
      done(stream.poll_flush(&mut write_cx));
      assert_eq!(stream.waiting(), 0);
      peer.read(&link.take_sent());
      let expected = [&payload[..], b"next"].concat();
      assert!(peer.opened() == expected);
    }
  }
}

/// A post-handshake warning alert (`HelloRequest` refusal under TLS 1.2) is flushed by reads once
/// the transport unblocks, waking any waiting writer whose write readiness the read took over.
#[test]
fn a_warning_alert_flushes_on_read_and_wakes_a_pending_write() {
  for suite in suites().into_iter().filter(|suite| !suite.is_tls13) {
    let asking = Suite {
      provider: peer::with_encrypter(&suite.provider, |inner, _| {
        Box::new(Asking { inner, seq: 0 })
      }),
      ..suite.clone()
    };
    let setup = || {
      let link = Link::new();
      let mut server = plain(Role::Client, &asking);
      let mut stream = meet(handshake(Role::Client, &suite, &link), &link, &mut *server).unwrap();
      link.deliver(&server.write(b"first"));
      assert_eq!(done(poll_fill(&mut stream)), 5);
      assert!(link.take_sent().is_empty());
      (stream, link, server)
    };

    // 1. Read-only / idle write side: a warning alert queued on a blocked transport is flushed by
    //    a later read poll once the transport unblocks.
    {
      let (mut stream, link, mut server) = setup();
      link.set_stuck(true);
      link.deliver(&server.write(b"second"));
      assert_eq!(done(poll_fill(&mut stream)), 6);
      assert!(stream.waiting() > 0);
      assert!(link.has_write_waker());

      link.set_stuck(false);
      assert!(poll_fill(&mut stream).is_pending());
      assert_eq!(stream.waiting(), 0);
      server.read(&link.take_sent());
      assert_eq!(server.error(), None);
    }

    // 2. Active pending caller write: a warning alert is flushed by the read alongside the queued
    //    data, and the waiting writer's waker is woken so it can observe completion.
    {
      let (mut stream, link, mut server) = setup();
      let payload = data(2, 4_000);
      link.set_stuck(true);
      assert_eq!(done(poll_write(&mut stream, &payload)), payload.len());
      let (write_waker, write_woken) = counting_waker();
      let mut write_cx = Context::from_waker(&write_waker);
      assert!(stream.poll_flush(&mut write_cx).is_pending());
      assert!(link.has_write_waker());
      link.take_write_lens();

      link.deliver(&server.write(b"second"));
      link.set_stuck(false);
      assert_eq!(done(poll_fill(&mut stream)), 6);
      assert_eq!(stream.waiting(), 0);
      assert!(!link.take_write_lens().is_empty());
      assert!(write_woken.load(Ordering::SeqCst) >= 1);

      done(stream.poll_flush(&mut write_cx));
      assert_eq!(stream.waiting(), 0);
      server.read(&link.take_sent());
      assert_eq!(server.error(), None);
      assert!(server.opened() == payload);
    }

    // 3. Warning alert queued on a blocked transport, then the write side polls and blocks on it:
    //    once the transport unblocks, a read poll flushes the alert and wakes the waiting writer.
    {
      let (mut stream, link, mut server) = setup();
      link.set_stuck(true);
      link.deliver(&server.write(b"second"));
      assert_eq!(done(poll_fill(&mut stream)), 6);
      assert!(stream.waiting() > 0);

      let (write_waker, write_woken) = counting_waker();
      let mut write_cx = Context::from_waker(&write_waker);
      assert!(
        stream
          .poll_write(&mut write_cx, &[IoSlice::new(b"after")])
          .is_pending()
      );
      assert!(link.has_write_waker());
      link.take_write_lens();

      link.set_stuck(false);
      assert!(poll_fill(&mut stream).is_pending());
      assert_eq!(stream.waiting(), 0);
      assert!(!link.take_write_lens().is_empty());
      assert!(write_woken.load(Ordering::SeqCst) >= 1);

      assert_eq!(
        done(stream.poll_write(&mut write_cx, &[IoSlice::new(b"after")])),
        5
      );
      done(stream.poll_flush(&mut write_cx));
      assert_eq!(stream.waiting(), 0);
      server.read(&link.take_sent());
      assert_eq!(server.error(), None);
      assert_eq!(server.opened(), b"after");
    }
  }
}

/// Reading while a shutdown is waiting on the transport must not flush the closure alert or clear
/// the write registration.
#[test]
fn a_read_does_not_drain_pending_shutdown() {
  for suite in suites() {
    for role in ROLES {
      let Connected {
        mut stream,
        link,
        mut peer,
      } = connected(role, &suite);
      link.set_stuck(true);
      let (write_waker, _) = counting_waker();
      let mut write_cx = Context::from_waker(&write_waker);
      assert!(stream.poll_shutdown(&mut write_cx).is_pending());
      let waiting = stream.waiting();
      assert!(waiting > 0);
      assert!(link.has_write_waker());
      link.take_write_lens();

      link.set_stuck(false);
      assert!(poll_fill(&mut stream).is_pending());
      assert_eq!(stream.waiting(), waiting);
      assert!(link.take_write_lens().is_empty());
      assert!(link.has_write_waker());

      done(stream.poll_shutdown(&mut write_cx));
      assert!(link.is_shut());
      peer.read(&link.take_sent());
      assert!(peer.is_closed());
    }
  }
}

/// Encrypter for a TLS 1.2 client that turns its second application write (`seq == 2`, right
/// after `Finished` and the request) into a renegotiation `ClientHello` handshake record.
struct Renegotiating {
  inner: Box<dyn RecordEncrypter>,
  client_hello: Vec<u8>,
}

impl RecordEncrypter for Renegotiating {
  fn encrypt(
    &mut self,
    record: Record<OutboundPlain<'_>>,
    seq: u64,
    out: &mut Vec<u8>,
  ) -> Result<(), rustls::Error> {
    if seq == 2 {
      let hello = OutboundPlain::from(self.client_hello.as_slice());
      let reneg = Record::new(ContentType::Handshake, record.version, hello);
      return self.inner.encrypt(reneg, seq, out);
    }
    self.inner.encrypt(record, seq, out)
  }

  fn encrypted_payload_len(&self, payload_len: usize) -> usize {
    self.inner.encrypted_payload_len(payload_len)
  }
}

/// A TLS 1.2 peer that asks for a large answer, stops reading, and sends one renegotiation
/// `ClientHello` must not cause a single-task reader/writer to wake itself in a spin loop.
#[test]
fn a_tls12_renegotiation_while_write_is_blocked_does_not_wake_the_same_task() {
  for suite in suites().into_iter().filter(|suite| !suite.is_tls13) {
    // Capture a valid TLS 1.2 ClientHello handshake message from a fresh peer.
    let mut probe = plain(Role::Server, &suite);
    let ch_record = probe.read(&[]);
    assert_eq!(ch_record.first().copied(), Some(22));
    let ch_len = usize::from(u16::from_be_bytes([ch_record[3], ch_record[4]]));
    let client_hello = ch_record[5..5 + ch_len].to_vec();
    assert_eq!(client_hello.first().copied(), Some(1));

    static RENEG_CLIENT_HELLO: Mutex<Vec<u8>> = Mutex::new(Vec::new());
    *RENEG_CLIENT_HELLO.lock().unwrap() = client_hello;

    let reneg = Suite {
      provider: peer::with_encrypter(&suite.provider, |inner, _| {
        Box::new(Renegotiating {
          inner,
          client_hello: RENEG_CLIENT_HELLO.lock().unwrap().clone(),
        })
      }),
      ..suite.clone()
    };

    let link = Link::new();
    let mut client = plain(Role::Server, &reneg);
    let mut stream = meet(handshake(Role::Server, &suite, &link), &link, &mut *client).unwrap();

    // Peer asks for a large answer.
    link.deliver(&client.write(b"GET /large"));
    let mut req_buf = [0u8; 32];
    assert_eq!(done(stream.poll_read(&mut context(), &mut req_buf)), 10);
    assert_eq!(&req_buf[..10], b"GET /large");

    // Server begins writing a large answer; peer stops reading so the transport blocks.
    let answer = data(3, 64_000);
    link.cut_writes(&[100, 0], false);
    let first_written = done(poll_write(&mut stream, &answer));
    assert!(first_written > 0 && first_written <= answer.len());
    assert!(stream.waiting() > 0);
    link.set_stuck(true);

    // Single driver task (like H2 owner or H1 duplex loop) shares one waker for read and write.
    let (task_waker, task_woken) = counting_waker();
    let mut task_cx = Context::from_waker(&task_waker);
    assert!(stream.poll_flush(&mut task_cx).is_pending());
    assert!(link.has_write_waker());

    // Peer sends one renegotiation ClientHello while still not reading.
    link.deliver(&client.write(b"reneg"));

    // Drive the single-task loop whenever it wakes itself; without the self-wake guard this spins
    // forever. With the guard, one poll processes the ClientHello, leaves the saved write waker
    // untouched on Pending flush, and returns Pending without waking itself.
    let mut polls = 0usize;
    let mut read_buf = [0u8; 64];
    loop {
      task_woken.store(0, Ordering::SeqCst);
      polls += 1;
      let _ = stream.poll_flush(&mut task_cx);
      let _ = stream.poll_read(&mut task_cx, &mut read_buf);
      if task_woken.load(Ordering::SeqCst) == 0 || polls >= 20 {
        break;
      }
    }
    assert_eq!(
      polls, 1,
      "single-task driver must not spin after TLS 1.2 renegotiation on a blocked write"
    );
    assert_eq!(task_woken.load(Ordering::SeqCst), 0);
    assert!(link.has_write_waker());

    // A separate task reading while flush is Pending registers both wakers without waking either
    // while the transport has no room; once room returns, both tasks wake.
    let (other_waker, other_woken) = counting_waker();
    let mut other_cx = Context::from_waker(&other_waker);
    assert!(stream.poll_read(&mut other_cx, &mut read_buf).is_pending());
    assert_eq!(
      task_woken.load(Ordering::SeqCst),
      0,
      "no task may be woken while the transport has no room"
    );
    assert_eq!(other_woken.load(Ordering::SeqCst), 0);
    link
      .take_write_waker()
      .expect("combined write waker registered on blocked transport")
      .wake();
    assert_eq!(task_woken.load(Ordering::SeqCst), 1);
    assert_eq!(other_woken.load(Ordering::SeqCst), 1);

    // Once the peer resumes reading, the remaining answer and warning alert drain cleanly.
    link.set_stuck(false);
    link.cut_writes(&[], false);
    let mut offset = first_written;
    while offset < answer.len() {
      offset += done(stream.poll_write(&mut task_cx, &[IoSlice::new(&answer[offset..])]));
    }
    done(stream.poll_flush(&mut task_cx));
    assert_eq!(stream.waiting(), 0);
    client.read(&link.take_sent());
    assert_eq!(client.error(), None);
    assert!(client.opened() == answer);
  }
}

/// Two tasks waiting for transport write room behind TLS must each be woken when room returns,
/// even if the other task polled last and then dropped its future; one task driving both halves
/// must pass its own waker directly without building a combined waker.
#[test]
fn two_write_waiters_both_wake_on_room_and_one_task_builds_no_combined_waker() {
  for suite in suites().into_iter().filter(|suite| !suite.is_tls13) {
    let asking = Suite {
      provider: peer::with_encrypter(&suite.provider, |inner, _| {
        Box::new(Asking { inner, seq: 0 })
      }),
      ..suite.clone()
    };
    let setup = || {
      let link = Link::new();
      let mut server = plain(Role::Client, &asking);
      let mut stream = meet(handshake(Role::Client, &suite, &link), &link, &mut *server).unwrap();
      link.deliver(&server.write(b"first"));
      let mut buf = [0u8; 16];
      assert_eq!(done(stream.poll_read(&mut context(), &mut buf)), 5);
      assert_eq!(&buf[..5], b"first");
      assert!(link.take_sent().is_empty());
      (stream, link, server)
    };

    // 1. Writer waits in flush; reader queues a protocol answer on blocked writes; writer polls
    //    once more and its future is then dropped; room returns -> reader wakes and sends answer.
    {
      let (mut stream, link, mut server) = setup();
      let payload = data(4, 4_000);
      link.set_stuck(true);
      assert_eq!(done(poll_write(&mut stream, &payload)), payload.len());
      let sealed_len = stream.waiting();
      assert!(sealed_len > 0);

      let (write_waker, write_woken) = counting_waker();
      let mut write_cx = Context::from_waker(&write_waker);
      assert!(stream.poll_flush(&mut write_cx).is_pending());

      let (read_waker, read_woken) = counting_waker();
      let mut read_cx = Context::from_waker(&read_waker);
      let mut buf = [0u8; 16];
      link.deliver(&server.write(b"second"));
      assert_eq!(done(stream.poll_read(&mut read_cx, &mut buf)), 6);
      assert_eq!(&buf[..6], b"second");
      assert!(stream.poll_read(&mut read_cx, &mut buf).is_pending());
      assert!(stream.waiting() > sealed_len);
      assert_eq!(write_woken.load(Ordering::SeqCst), 0);
      assert_eq!(read_woken.load(Ordering::SeqCst), 0);

      // Writer polls once more, then its future is dropped while the stream stays alive.
      assert!(stream.poll_flush(&mut write_cx).is_pending());
      assert_eq!(write_woken.load(Ordering::SeqCst), 0);
      assert_eq!(read_woken.load(Ordering::SeqCst), 0);
      drop(write_waker);

      // Transport gets room: reader's task must be woken so the protocol answer goes out.
      link.set_stuck(false);
      link
        .take_write_waker()
        .expect("combined write waker registered")
        .wake();
      assert_eq!(
        read_woken.load(Ordering::SeqCst),
        1,
        "reader task must wake after writer polled last and dropped"
      );

      assert!(stream.poll_read(&mut read_cx, &mut buf).is_pending());
      assert_eq!(stream.waiting(), 0);
      let sent = link.take_sent();
      assert!(sent.len() > sealed_len);
      server.read(&sent);
      assert_eq!(server.error(), None);
      assert!(server.opened() == payload);
    }

    // 2. Mirror: reader polls last on blocked writes and its future is dropped; room returns ->
    //    writer wakes and finishes flushing.
    {
      let (mut stream, link, mut server) = setup();
      let payload = data(5, 4_000);
      link.set_stuck(true);
      assert_eq!(done(poll_write(&mut stream, &payload)), payload.len());
      let sealed_len = stream.waiting();
      assert!(sealed_len > 0);

      let (write_waker, write_woken) = counting_waker();
      let mut write_cx = Context::from_waker(&write_waker);
      assert!(stream.poll_flush(&mut write_cx).is_pending());

      let (read_waker, read_woken) = counting_waker();
      let mut read_cx = Context::from_waker(&read_waker);
      let mut buf = [0u8; 16];
      link.deliver(&server.write(b"second"));
      assert_eq!(done(stream.poll_read(&mut read_cx, &mut buf)), 6);
      assert_eq!(&buf[..6], b"second");
      assert!(stream.poll_read(&mut read_cx, &mut buf).is_pending());
      assert!(stream.waiting() > sealed_len);
      assert_eq!(write_woken.load(Ordering::SeqCst), 0);
      assert_eq!(read_woken.load(Ordering::SeqCst), 0);

      // Reader's future is dropped while the stream stays alive.
      drop(read_waker);

      // Transport gets room: writer's task must wake and finish flushing.
      link.set_stuck(false);
      link
        .take_write_waker()
        .expect("combined write waker registered")
        .wake();
      assert_eq!(
        write_woken.load(Ordering::SeqCst),
        1,
        "writer task must wake after reader polled last and dropped"
      );

      done(stream.poll_flush(&mut write_cx));
      assert_eq!(stream.waiting(), 0);
      let sent = link.take_sent();
      assert!(sent.len() > sealed_len);
      server.read(&sent);
      assert_eq!(server.error(), None);
      assert!(server.opened() == payload);
    }

    // 3. One task for both halves: no combined waker is built when both slots name the same task.
    {
      let (mut stream, link, mut server) = setup();
      let payload = data(6, 4_000);
      link.set_stuck(true);
      assert_eq!(done(poll_write(&mut stream, &payload)), payload.len());

      let (task_waker, task_woken) = counting_waker();
      let mut task_cx = Context::from_waker(&task_waker);
      assert!(stream.poll_flush(&mut task_cx).is_pending());

      let mut buf = [0u8; 16];
      link.deliver(&server.write(b"second"));
      assert_eq!(done(stream.poll_read(&mut task_cx, &mut buf)), 6);
      assert_eq!(&buf[..6], b"second");
      assert!(stream.poll_read(&mut task_cx, &mut buf).is_pending());
      assert_eq!(task_woken.load(Ordering::SeqCst), 0);

      let registered_by_read = link
        .take_write_waker()
        .expect("single-task write waker registered by reader");
      assert!(
        registered_by_read.will_wake(&task_waker),
        "single-task reader behind same-task writer must not allocate a combined waker"
      );

      assert!(stream.poll_flush(&mut task_cx).is_pending());
      let registered_by_write = link
        .take_write_waker()
        .expect("single-task write waker registered by writer");
      assert!(
        registered_by_write.will_wake(&task_waker),
        "single-task writer behind same-task reader must not allocate a combined waker"
      );
      assert_eq!(task_woken.load(Ordering::SeqCst), 0);

      link.set_stuck(false);
      done(stream.poll_flush(&mut task_cx));
      assert_eq!(stream.waiting(), 0);
      server.read(&link.take_sent());
      assert_eq!(server.error(), None);
      assert!(server.opened() == payload);
    }
  }
}
