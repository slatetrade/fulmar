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

/// A post-handshake warning alert (`HelloRequest` refusal under TLS 1.2) is still flushed by reads
/// on an idle write side (including across a blocked transport), but never steals an active
/// pending write or clears its write registration.
#[test]
fn a_warning_alert_waits_for_a_pending_write_and_flushes_when_idle() {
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

    // 2. Active pending caller write: a warning alert is appended behind the waiting data and left
    //    for the write side to drain without disturbing its write registration.
    {
      let (mut stream, link, mut server) = setup();
      let payload = data(2, 4_000);
      link.set_stuck(true);
      assert_eq!(done(poll_write(&mut stream, &payload)), payload.len());
      let waiting_before = stream.waiting();
      let (write_waker, _) = counting_waker();
      let mut write_cx = Context::from_waker(&write_waker);
      assert!(stream.poll_flush(&mut write_cx).is_pending());
      assert!(link.has_write_waker());
      link.take_write_lens();

      link.deliver(&server.write(b"second"));
      link.set_stuck(false);
      assert_eq!(done(poll_fill(&mut stream)), 6);
      assert!(stream.waiting() > waiting_before);
      assert!(link.take_write_lens().is_empty());
      assert!(link.has_write_waker());

      done(stream.poll_flush(&mut write_cx));
      assert_eq!(stream.waiting(), 0);
      server.read(&link.take_sent());
      assert_eq!(server.error(), None);
      assert!(server.opened() == payload);
    }

    // 3. Warning alert queued on a blocked transport, then the write side polls and blocks on it:
    //    once the write side owns write readiness, a later read poll must not drain the alert.
    {
      let (mut stream, link, mut server) = setup();
      link.set_stuck(true);
      link.deliver(&server.write(b"second"));
      assert_eq!(done(poll_fill(&mut stream)), 6);
      let alert_len = stream.waiting();
      assert!(alert_len > 0);

      let (write_waker, _) = counting_waker();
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
      assert_eq!(stream.waiting(), alert_len);
      assert!(link.take_write_lens().is_empty());
      assert!(link.has_write_waker());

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
