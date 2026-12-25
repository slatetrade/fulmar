//! How data goes out and comes in.

use super::*;
use crate::{testing::counting_waker, tls::testing::Random};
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
