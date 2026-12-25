use super::*;
use crate::tls::testing::{self, Link, Peer, ROLES, Role, Suite, data, providers, suites};
use fulmar_tls::{
  RecordIoError,
  harness::{self, Manager, Session, peer},
  rustls::{
    self,
    crypto::cipher::{OutboundPlain, Record, RecordEncrypter},
  },
};
use proptest::{collection::vec, prelude::*};
use std::{
  cell::Cell,
  collections::VecDeque,
  error::Error as _,
  sync::Arc,
  task::{Context, Poll, Waker},
  thread,
};

/// The input of a layer, and what plays the transport behind it: bytes that have arrived and that
/// nobody has read.
#[derive(Default)]
struct Bench {
  input: Input,
  transport: VecDeque<u8>,
  /// Whether the peer has closed its side behind these bytes.
  has_ended: bool,
}

impl Bench {
  /// Reads until the transport has nothing or the window is full.
  fn read(&mut self) {
    while self.has_ended || !self.transport.is_empty() {
      let spare = self.input.spare(self.transport.len().max(1));
      if spare.is_empty() {
        return;
      }
      let len = spare.len().min(self.transport.len());
      for (to, byte) in spare.iter_mut().zip(self.transport.drain(..len)) {
        *to = byte;
      }
      assert!(self.input.received(len));
      if len == 0 {
        return;
      }
    }
  }
}

impl RxBuf for Bench {
  fn window(&mut self) -> &mut [u8] {
    self.input.window()
  }

  fn advance(&mut self, n: usize) -> Result<(), AdvanceRefused> {
    self.input.advance(n)
  }

  fn eof(&self) -> bool {
    self.input.eof()
  }
}

impl Manager for Bench {
  fn receive(&mut self, bytes: &[u8]) {
    self.transport.extend(bytes);
    self.read();
  }

  fn finish(&mut self) {
    self.has_ended = true;
    self.read();
  }

  fn rearrange(&mut self, choice: u32) {
    match choice % 16 {
      // The end of a poll, on this thread or on another one that has taken the connection over.
      0 => {
        let mut input = mem::take(&mut self.input);
        let there = thread::spawn(move || {
          input.settle();
          input
        });
        self.input = there.join().unwrap();
      }
      1..=5 => self.input.settle(),
      // Room is offered, and nothing is read.
      6..=10 => {
        self.input.spare(usize::MAX);
      }
      // Another connection uses the buffers of this thread.
      _ => {
        let mut other = Input::default();
        let spare = other.spare(usize::MAX);
        spare.fill(0xCC);
        let len = spare.len();
        assert!(other.received(len));
      }
    }
  }
}

#[test]
fn gate_2() {
  for provider in providers() {
    let sessions = Session::record_all(&provider).unwrap();
    harness::check(&sessions, Bench::default).unwrap();
  }
}

/// The count of a read that cannot be true changes nothing: with it, old bytes of another
/// connection would come into the window.
#[test]
fn a_read_cannot_say_more_than_it_had() {
  let mut input = Input::default();
  assert!(!input.received(1));
  assert!(!input.received(0));
  input.spare(10).fill(1);
  assert!(!input.received(11));
  assert!(!input.received(10));
  input.spare(10).fill(2);
  input.settle();
  assert!(!input.received(10));
  assert!(input.window().is_empty());
  assert!(!input.eof());

  input.spare(10).fill(3);
  assert!(input.received(9));
  assert_eq!(input.window(), [3; 9]);
  input.spare(1);
  assert!(input.received(0));
  assert!(input.eof());
}

/// A layer with its transport, and plain rustls at the other end.
struct Side {
  layer: Layer,
  link: Link,
  peer: Box<dyn Peer>,
  /// How many bytes the peer has sent.
  delivered: usize,
}

impl Side {
  /// `ours` and `theirs` are the suite of the connection, whatever they do with a record beside
  /// sealing it.
  fn new(role: Role, ours: &rustls::crypto::CryptoProvider, theirs: &Suite) -> Self {
    let theirs = theirs.provider.clone();
    let mut flight = Vec::new();
    let (io, peer) = match role {
      Role::Client => {
        let config = Arc::new(peer::client_config(ours.clone()).unwrap());
        let name = peer::server_name();
        let io = RecordIo::client(&config, name, Some(&[]), &mut flight).unwrap();
        let server = peer::server_config(theirs, &[64]).unwrap();
        (io, testing::server(server))
      }
      Role::Server => {
        let config = Arc::new(peer::server_config(ours.clone(), &[64]).unwrap());
        let client = peer::client_config(theirs).unwrap();
        (
          RecordIo::server(&config).unwrap(),
          testing::client(client, peer::server_name()),
        )
      }
    };
    Self {
      layer: Layer::new(io, flight, Progress::zero(), false),
      link: Link::new(),
      peer,
      delivered: 0,
    }
  }

  fn over(role: Role, suite: &Suite) -> Self {
    Self::new(role, &suite.provider, suite)
  }

  /// The same with a peer that puts empty records between the others, and pads.
  fn with_noisy_peer(role: Role, suite: &Suite) -> Self {
    let noisy = Suite {
      provider: peer::chatty(&suite.provider),
      ..suite.clone()
    };
    Self::new(role, &suite.provider, &noisy)
  }

  /// The peer sends this.
  fn deliver(&mut self, bytes: &[u8]) {
    self.delivered += bytes.len();
    self.link.deliver(bytes);
  }

  /// Gives the peer what the transport has, and the layer what the peer says to that.
  fn exchange(&mut self) {
    let answer = self.peer.read(&self.link.take_sent());
    self.deliver(&answer);
    assert_eq!(self.peer.error(), None);
  }

  fn handshake(&mut self) {
    for _ in 0..100_000 {
      let handshake = self.layer.poll_handshake(&mut self.link, &mut context());
      self.exchange();
      // Nothing of the caller's has gone out.
      let progress = self.layer.progress();
      assert_eq!((progress.taken, progress.exposed), (0, 0));
      if let Poll::Ready(done) = handshake {
        done.unwrap();
        assert!(self.layer.unsent().is_empty());
        assert!(!self.peer.is_handshaking());
        return;
      }
    }
    panic!("the handshake does not end");
  }

  fn poll_write(&mut self, bytes: &[u8]) -> Poll<Result<usize, Error>> {
    let parts = [IoSlice::new(bytes)];
    let cx = &mut context();
    self.layer.poll_write(&mut self.link, cx, &parts)
  }

  fn poll_flush(&mut self) -> Poll<Result<(), Error>> {
    self.layer.poll_flush(&mut self.link, &mut context())
  }

  /// Gives the peer what the transport has, and compares what it can have read with the counts.
  fn check_exposed(&mut self) {
    self.exchange();
    let Progress { taken, exposed, .. } = self.layer.progress();
    let opened = self.peer.opened().len() as u64;
    assert!(
      opened <= exposed,
      "the peer has {opened}, and not {exposed}"
    );
    assert!(exposed <= taken, "{exposed} of {taken}");
    if self.layer.unsent().is_empty() {
      assert_eq!(exposed, taken);
    }
  }
}

fn context() -> Context<'static> {
  Context::from_waker(Waker::noop())
}

/// What the peer does after the handshake.
#[derive(Debug, Clone, Copy)]
enum Act {
  Data(usize),
  KeyUpdate,
}

/// What the reader of a stream does.
#[derive(Debug, Clone, Copy)]
enum Op {
  Fill(usize),
  Consume(usize),
  Read(usize),
  Settle,
}

#[derive(Debug, Clone)]
struct Plan {
  acts: Vec<Act>,
  /// Whether the peer sends a closure alert before it closes its side.
  closes: bool,
  /// They come over and over, until the input has ended.
  ops: Vec<Op>,
  /// How the bytes of the peer are cut, and whether over and over. 0 is a `Pending`.
  pieces: Vec<usize>,
  repeats: bool,
}

/// Lets the peer do its acts, and reads what comes as `plan` says. Returns how many bytes the peer
/// has sent.
fn play(role: Role, suite: &Suite, plan: &Plan) -> usize {
  let mut side = Side::with_noisy_peer(role, suite);
  side.link.cut_reads(&plan.pieces, plan.repeats);
  side.handshake();

  let mut sent = Vec::new();
  for (seed, act) in (1..).zip(&plan.acts) {
    let wire = match *act {
      Act::Data(len) => {
        let data = data(seed, len);
        sent.extend_from_slice(&data);
        side.peer.write(&data)
      }
      Act::KeyUpdate => side.peer.refresh_keys(),
    };
    side.deliver(&wire);
  }
  if plan.closes {
    let alert = side.peer.close();
    side.deliver(&alert);
  }
  side.link.end();

  let mut got = Vec::new();
  // How much of the plaintext is reported and not consumed.
  let mut here = 0;
  let mut has_ended = false;
  for op in plan.ops.iter().copied().cycle().take(1_000_000) {
    let (layer, link, cx) = (&mut side.layer, &mut side.link, &mut context());
    match op {
      Op::Fill(room) => match layer.poll_fill(link, cx, room) {
        Poll::Ready(Ok(new)) => {
          here += new;
          has_ended = new == 0;
        }
        Poll::Ready(Err(error)) => panic!("{error:?}"),
        Poll::Pending => {}
      },
      Op::Consume(len) => {
        let len = len.min(here);
        got.extend_from_slice(&layer.filled()[..len]);
        layer.consume(len);
        here -= len;
      }
      Op::Read(len) => {
        let mut into = vec![0; len];
        match layer.poll_read(link, cx, &mut into) {
          Poll::Ready(Ok(read)) => {
            got.extend_from_slice(&into[..read]);
            has_ended = read == 0 && len != 0;
            // If nothing was here, it has opened a record that can be longer than `into`.
            here = here.checked_sub(read).unwrap_or(layer.filled().len());
          }
          Poll::Ready(Err(error)) => panic!("{error:?}"),
          Poll::Pending => {}
        }
      }
      Op::Settle => layer.settle(),
    }
    assert_eq!(layer.filled().len(), here);
    if has_ended {
      break;
    }
  }
  assert!(has_ended, "the input does not end");
  got.extend_from_slice(side.layer.filled());
  assert!(got == sent, "{} bytes, and not {}", got.len(), sent.len());
  let end = if plan.closes {
    InputEnd::Clean
  } else {
    InputEnd::Truncated
  };
  assert_eq!(side.layer.input_end(), Some(end));
  let again = side
    .layer
    .poll_fill(&mut side.link, &mut context(), usize::MAX);
  assert!(matches!(again, Poll::Ready(Ok(0))));
  side.delivered
}

#[test]
fn input_is_the_same_wherever_it_is_cut() {
  let count = suites().len() / providers().len();
  for suite in suites().into_iter().take(count) {
    for role in ROLES {
      let mut plan = Plan {
        acts: vec![
          Act::Data(1),
          Act::Data(40),
          Act::KeyUpdate,
          Act::Data(300),
          Act::Data(2),
        ],
        closes: true,
        ops: vec![
          Op::Fill(usize::MAX),
          Op::Consume(30),
          Op::Settle,
          Op::Read(90),
        ],
        pieces: vec![],
        repeats: false,
      };
      let len = play(role, &suite, &plan);
      assert!(len > 500);
      for cut in 1..len {
        plan.pieces = vec![cut, 0];
        assert_eq!(play(role, &suite, &plan), len);
      }
    }
  }
}

fn act() -> impl Strategy<Value = Act> {
  prop_oneof![
    6 => (0..3_000usize).prop_map(Act::Data),
    2 => (0..18_000usize).prop_map(Act::Data),
    1 => Just(Act::KeyUpdate),
  ]
}

fn op() -> impl Strategy<Value = Op> {
  prop_oneof![
    2 => Just(Op::Fill(usize::MAX)),
    2 => (1..40_000usize).prop_map(Op::Fill),
    1 => (1..60usize).prop_map(Op::Fill),
    2 => (0..20_000usize).prop_map(Op::Consume),
    2 => (0..400usize).prop_map(Op::Read),
    1 => (0..70_000usize).prop_map(Op::Read),
    2 => Just(Op::Settle),
  ]
}

fn plan() -> impl Strategy<Value = Plan> {
  let piece = prop_oneof![
    2 => Just(0usize),
    3 => 1..40usize,
    2 => 1..3_000usize,
    1 => 1..70_000usize,
  ];
  (
    vec(act(), 0..6),
    any::<bool>(),
    vec(op(), 0..10),
    vec(piece, 0..8),
    any::<bool>(),
  )
    .prop_map(|(acts, closes, mut ops, mut pieces, repeats)| {
      // So that every round gets somewhere.
      ops.extend([Op::Fill(usize::MAX), Op::Consume(usize::MAX)]);
      pieces.push(700);
      Plan {
        acts,
        closes,
        ops,
        pieces,
        repeats,
      }
    })
}

proptest! {
  /// The peer sends session tickets, empty records, padding and key updates between its data, and a
  /// closure alert or none.
  #[test]
  fn input_is_the_same_however_it_comes(plan in plan(), at in 0..1_000usize, is_server in any::<bool>()) {
    let suites = suites();
    let role = if is_server { Role::Server } else { Role::Client };
    play(role, &suites[at % suites.len()], &plan);
  }
}

/// How a transport takes what it is given, and what is written to it.
type Traffic = (&'static [usize], &'static [usize]);

const BYTEWISE: Traffic = (&[1, 0], &[1, 300, 17_000, 40, 5]);

/// The pieces end inside a header, inside a record and behind several.
const PIECEWISE: Traffic = (
  &[3, 0, 2, 0, 100, 0, 16_390, 0, 1, 0, 40_000, 0],
  &[1, 300, 17_000, 200_000, 5],
);

/// Whatever the transport has goes to a plain peer at once.
#[test]
fn exposed_is_what_a_peer_can_open() {
  for suite in suites() {
    for (role, (pieces, writes)) in ROLES
      .into_iter()
      .flat_map(|role| [(role, BYTEWISE), (role, PIECEWISE)])
    {
      let mut side = Side::over(role, &suite);
      side.link.cut_writes(pieces, true);
      side.handshake();
      let mut written = Vec::new();
      for (seed, len) in (1..).zip(writes) {
        // The peer renews its keys and asks for the same, and the answer goes out in front of the
        // next record.
        let update = side.peer.refresh_keys();
        side.deliver(&update);
        let fill = side
          .layer
          .poll_fill(&mut side.link, &mut context(), usize::MAX);
        assert!(fill.is_pending());

        let data = data(seed, *len);
        written.extend_from_slice(&data);
        let mut left = &data[..];
        while !left.is_empty() {
          if let Poll::Ready(taken) = side.poll_write(left) {
            left = &left[taken.unwrap()..];
          }
          side.check_exposed();
          // The key update counts as if its five bytes were data.
          let opened = side.peer.opened().len() as u64;
          assert!(side.layer.progress().exposed <= opened + 5);
        }
      }
      loop {
        let end = side.layer.poll_shutdown(&mut side.link, &mut context());
        side.check_exposed();
        if let Poll::Ready(end) = end {
          end.unwrap();
          break;
        }
      }
      assert!(side.peer.opened() == written);
      assert!(side.peer.is_closed() && side.link.is_shut());
      assert_eq!(side.layer.progress().taken, written.len() as u64);
    }
  }
}

/// A boxed stream that fails can have sent a part of what it was given, and says nothing of it.
#[test]
fn exposed_is_what_a_peer_can_open_when_the_transport_breaks() {
  for suite in suites() {
    for role in ROLES {
      for broken_at in [0, 4, 5, 100, 16_388, 16_389, 16_390, 33_000, 50_000] {
        let mut side = Side::over(role, &suite);
        side.layer.loses_count = true;
        side.handshake();
        side.link.break_after(broken_at);

        // The bytes are the stream's before the transport is asked.
        let taken = side.poll_write(&data(1, 60_000));
        assert!(matches!(taken, Poll::Ready(Ok(60_000))));
        side.check_exposed();
        let progress = side.layer.progress();
        assert_eq!((progress.taken, progress.exposed), (60_000, 60_000));
        assert!(side.layer.unsent().is_empty());

        // The error stays, and nobody asks the transport again.
        for _ in 0..2 {
          let error = failed(side.poll_write(b"more"));
          assert_eq!(error.kind(), ErrorKind::Closed);
          assert_eq!(failed(side.poll_flush()).kind(), ErrorKind::Closed);
          assert!(side.link.take_sent().is_empty());
        }
        assert_eq!(side.layer.progress(), progress);
      }
    }
  }
}

fn failed<T>(poll: Poll<Result<T, Error>>) -> Error {
  match poll {
    Poll::Ready(Err(error)) => error,
    Poll::Ready(Ok(_)) => panic!("no error"),
    Poll::Pending => panic!("nothing yet"),
  }
}

/// A socket that fails has taken nothing. So a request of which it had less than a record can go to
/// another connection.
#[test]
fn a_socket_that_breaks_has_exposed_what_it_took() {
  for suite in suites() {
    let mut side = Side::over(Role::Client, &suite);
    side.handshake();
    let before = side.layer.progress().wire;
    side.link.cut_writes(&[5_000, 0], false);
    let taken = side.poll_write(&data(1, 10_000));
    assert!(matches!(taken, Poll::Ready(Ok(10_000))));
    side.link.break_after(0);
    assert_eq!(failed(side.poll_flush()).kind(), ErrorKind::Closed);

    let progress = side.layer.progress();
    assert_eq!((progress.taken, progress.exposed), (10_000, 0));
    assert_eq!(progress.wire, before + 5_000);
    assert!(!side.layer.unsent().is_empty());
    side.exchange();
    assert!(side.peer.opened().is_empty());
  }
}

/// A transport that says it has taken more than it was given can have sent all of it.
#[test]
fn a_write_cannot_say_more_than_it_had() {
  let mut side = Side::over(Role::Client, &suites()[0]);
  side.handshake();
  side.link.set_stuck(true);
  assert!(matches!(side.poll_write(b"request"), Poll::Ready(Ok(7))));
  let waiting = side.layer.unsent().len();
  let before = side.layer.progress();
  assert_eq!((before.taken, before.exposed), (7, 0));

  let error = side.layer.sent(waiting + 1).unwrap_err();
  assert_eq!(error.kind(), ErrorKind::Internal);
  let after = Progress {
    exposed: 7,
    ..before
  };
  assert_eq!(side.layer.progress(), after);
  assert!(side.layer.unsent().is_empty());
  assert_eq!(failed(side.poll_write(b"x")).kind(), ErrorKind::Internal);
  assert_eq!(failed(side.poll_flush()).kind(), ErrorKind::Internal);
}

/// A full record of TLS 1.3 has 16,367 bytes of plaintext and 16,389 on the wire.
#[test]
fn a_record_counts_with_its_last_byte() {
  let suite = suites().into_iter().find(|suite| suite.is_tls13).unwrap();
  let mut side = Side::over(Role::Client, &suite);
  side.handshake();
  let before = side.layer.progress().wire;
  let progress = |exposed, wire| Progress {
    taken: 20_000,
    exposed,
    wire: before + wire,
  };

  let pieces = [16_388, 0, 1, 0, 100, 0];
  side.link.cut_writes(&pieces, false);
  let taken = side.poll_write(&data(1, 20_000));
  assert!(matches!(taken, Poll::Ready(Ok(20_000))));
  assert_eq!(side.layer.progress(), progress(0, 16_388));
  assert_eq!(side.layer.unsent().len(), 1 + 5 + 3_633 + 17);
  assert!(side.poll_flush().is_pending());
  assert_eq!(side.layer.progress(), progress(16_367, 16_389));
  assert!(side.poll_flush().is_pending());
  assert_eq!(side.layer.progress(), progress(16_367, 16_489));
  assert!(matches!(side.poll_flush(), Poll::Ready(Ok(()))));
  assert_eq!(side.layer.progress(), progress(20_000, 20_000 + 2 * 22));
}

thread_local! {
  /// How many more records the encrypter seals. `None`: all.
  static SEALS: Cell<Option<usize>> = const { Cell::new(None) };
}

/// An encrypter that fails when a test tells it to.
struct Failing(Box<dyn RecordEncrypter>);

impl RecordEncrypter for Failing {
  fn encrypt(
    &mut self,
    record: Record<OutboundPlain<'_>>,
    seq: u64,
    out: &mut Vec<u8>,
  ) -> Result<(), rustls::Error> {
    if let Some(left) = SEALS.get() {
      let left = left.checked_sub(1).ok_or(rustls::Error::EncryptError)?;
      SEALS.set(Some(left));
    }
    self.0.encrypt(record, seq, out)
  }

  fn encrypted_payload_len(&self, payload_len: usize) -> usize {
    self.0.encrypted_payload_len(payload_len)
  }
}

/// The records before the one that failed go out, so the peer can read them.
#[test]
fn a_seal_that_fails_ends_the_sending_side() {
  for suite in suites() {
    for role in ROLES {
      SEALS.set(None);
      let failing = peer::with_encrypter(&suite.provider, |inner, _| Box::new(Failing(inner)));
      let mut side = Side::new(role, &failing, &suite);
      side.handshake();
      SEALS.set(Some(3));
      let error = failed(side.poll_write(&data(1, 65_000)));
      assert_eq!(error.kind(), ErrorKind::Tls);
      assert!(error.source().unwrap().is::<RecordIoError>());
      side.check_exposed();
      // One record less than were sealed, because the last one could be the one that failed.
      let limit = side.layer.record_plaintext().unwrap().get();
      assert_eq!(side.peer.opened().len(), 2 * limit);

      SEALS.set(None);
      assert_eq!(failed(side.poll_write(b"more")).kind(), ErrorKind::Tls);
      assert_eq!(failed(side.poll_flush()).kind(), ErrorKind::Tls);
      assert!(side.link.take_sent().is_empty());
    }
  }
}

/// Neither a connection that waits in its handshake nor one that has said all has any memory for
/// input and output.
#[test]
fn an_idle_connection_holds_no_buffer() {
  let capacities = |layer: &Layer| {
    (
      layer.input.window.capacity(),
      layer.output.sealed.capacity(),
    )
  };
  for suite in suites() {
    for role in ROLES {
      let mut side = Side::over(role, &suite);
      let handshake = side.layer.poll_handshake(&mut side.link, &mut context());
      assert!(handshake.is_pending());
      assert_eq!(capacities(&side.layer), (0, 0));
      side.handshake();

      let taken = side.poll_write(&data(1, 60_000));
      assert!(matches!(taken, Poll::Ready(Ok(60_000))));
      assert!(matches!(side.poll_flush(), Poll::Ready(Ok(()))));
      side.exchange();
      let answer = side.peer.write(&data(2, 9_000));
      side.deliver(&answer);
      let fill = side
        .layer
        .poll_fill(&mut side.link, &mut context(), usize::MAX);
      assert!(matches!(fill, Poll::Ready(Ok(9_000))));
      side.layer.consume(9_000);
      let (window, sealed) = capacities(&side.layer);
      assert!(window != 0 && sealed != 0);
      side.layer.settle();
      assert_eq!(capacities(&side.layer), (0, 0));
    }
  }
}

/// `Debug` is for logs, and what lies in the window is the application's.
#[test]
fn debug_prints_no_byte() {
  let mut side = Side::over(Role::Client, &suites()[0]);
  side.handshake();
  let secret = side.peer.write(b"PASSWORD");
  side.deliver(&secret);
  let fill = side
    .layer
    .poll_fill(&mut side.link, &mut context(), usize::MAX);
  assert!(matches!(fill, Poll::Ready(Ok(8))));
  assert_eq!(side.layer.filled(), b"PASSWORD");
  let text = format!("{:?}", side.layer);
  assert!(text.contains("filled: 8"), "{text}");
  assert!(
    !text.contains("PASS") && !text.contains("80, 65, 83"),
    "{text}"
  );
}
