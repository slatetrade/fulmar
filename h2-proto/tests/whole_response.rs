//! `Connection::send_whole_response` beside `send_response` and `start_data`, which do the same
//! in two steps.
#![cfg(any(feature = "alloc", feature = "std"))]

use h2_proto::{
  Client, Connection, Error, Event, FRAME_HEADER_LEN, H2Error, HeaderField, InboundItem, Limits,
  Role, Server, SettingsUpdate, StreamId, max_head_len,
};
use proptest::{prelude::*, test_runner::TestCaseError};

fn sid(id: u32) -> StreamId {
  StreamId::new(id).expect("stream id")
}

/// Takes everything that `conn` has queued.
fn drain<Ro: Role>(conn: &mut Connection<Ro>, into: &mut Vec<u8>) {
  while let Some(run) = conn.poll_transmit() {
    let len = run.len();
    into.extend_from_slice(run.bytes());
    conn.consume_transmit(len).expect("consume_transmit");
  }
}

type Fields = Vec<(Vec<u8>, Vec<u8>)>;

fn fields(head: &[(&str, &str)]) -> Fields {
  let owned = |&(name, value): &(&str, &str)| (name.into(), value.into());
  head.iter().map(owned).collect()
}

/// The most octets that a head can take on the wire.
fn longest(head: &[(&str, &str)]) -> usize {
  let octets = head.iter().map(|(name, value)| name.len() + value.len());
  max_head_len(octets.sum(), head.len())
}

/// What a client has read on a stream: a head, or octets of a body and whether they end it.
#[derive(Debug, PartialEq)]
enum Read {
  Head(StreamId, Fields),
  Data(StreamId, usize, bool),
}

/// A server and its client, and what is on the way between them.
struct Pair {
  client: Connection<Client>,
  server: Connection<Server>,
  out: Vec<u8>,
  read: Vec<Read>,
}

impl Pair {
  fn new(limits: Limits) -> Self {
    let mut pair = Self {
      client: Connection::new(limits),
      server: Connection::new(Limits::for_server()),
      out: Vec::new(),
      read: Vec::new(),
    };
    pair.client.start().expect("start");
    pair.server.start().expect("start");
    for _ in 0..2 {
      pair.feed_server();
      pair.feed_client();
    }
    pair
  }

  fn feed_server(&mut self) {
    let mut input = Vec::new();
    drain(&mut self.client, &mut input);
    let taken = self.server.handle_bytes(&input, |_| {});
    assert_eq!(taken, Ok(input.len()));
    while self.server.poll_event().is_some() {}
  }

  fn feed_client(&mut self) {
    drain(&mut self.server, &mut self.out);
    let input = core::mem::take(&mut self.out);
    let (read, mut fields) = (&mut self.read, Fields::new());
    let taken = self.client.handle_bytes(&input, |item| match item {
      InboundItem::HeaderField(item) => {
        let field = item.field();
        fields.push((field.name().to_vec(), field.value().to_vec()));
      }
      InboundItem::HeadersComplete(item) => {
        read.push(Read::Head(item.stream_id(), core::mem::take(&mut fields)));
      }
      InboundItem::Data(item) => {
        let (stream, len) = (item.stream_id(), item.payload().len());
        read.push(Read::Data(stream, len, item.end_stream()));
      }
      _ => {}
    });
    assert_eq!(taken, Ok(input.len()));
    while let Some(event) = self.client.poll_event() {
      assert!(!matches!(event, Event::StreamError(_)), "{event:?}");
    }
  }

  fn get(&mut self) -> StreamId {
    let stream = self.client.send_request(&request("GET"), true);
    self.feed_server();
    stream.expect("request")
  }

  /// Answers in one step.
  fn whole(&mut self, stream: StreamId, head: &[(&str, &str)], len: usize) -> Result<(), Error> {
    let max_head = longest(head);
    let most = max_head + if len > 0 { FRAME_HEADER_LEN } else { 0 };
    let (out, mut calls) = (&mut self.out, 0);
    let sent = self
      .server
      .send_whole_response(stream, &head, max_head, len, |front| {
        calls += 1;
        assert!(front.len() <= most, "{} and not {most}", front.len());
        out.extend_from_slice(front);
        out.resize(out.len() + len, b'~');
        true
      });
    assert_eq!(calls, usize::from(sent.is_ok()));
    sent
  }

  /// Answers in two steps, and returns how many octets of the body have gone out.
  fn in_two(
    &mut self,
    stream: StreamId,
    head: &[(&str, &str)],
    len: usize,
  ) -> Result<usize, Error> {
    self.server.send_response(stream, &head, len == 0)?;
    drain(&mut self.server, &mut self.out);
    if len == 0 {
      return Ok(0);
    }
    let start = self.server.start_data(stream, len, true)?;
    self.out.extend_from_slice(start.header());
    self.out.resize(self.out.len() + start.len(), b'~');
    Ok(start.len())
  }

  /// What can be seen of the server from outside.
  fn look(&self, streams: &[StreamId]) -> String {
    let each: Vec<_> = streams.iter().map(|&id| self.server.stream(id)).collect();
    let is_over = self.server.is_shutdown_complete();
    format!("{:?} {each:?} {is_over}", self.server)
  }
}

fn request(method: &str) -> [HeaderField<'_>; 4] {
  [
    HeaderField::new(b":method", method.as_bytes()),
    HeaderField::new(b":scheme", b"https"),
    HeaderField::new(b":authority", b"whole.example"),
    HeaderField::new(b":path", b"/"),
  ]
}

#[test]
fn a_head_and_its_body_stand_in_one_run() {
  let mut pair = Pair::new(Limits::for_client());
  let stream = pair.get();
  let mut front = Vec::new();
  let head = [(":status", "204")];
  let sent = pair
    .server
    .send_whole_response(stream, &head, longest(&head), 0, |run| {
      front = run.to_vec();
      true
    });
  assert_eq!(sent, Ok(()));
  // HEADERS with END_STREAM and END_HEADERS, and no DATA.
  assert_eq!(front, [0, 0, 1, 1, 5, 0, 0, 0, 1, 0x89]);

  let stream = pair.get();
  let head = [(":status", "200"), ("content-length", "700")];
  let sent = pair
    .server
    .send_whole_response(stream, &head, longest(&head), 700, |run| {
      front = run.to_vec();
      true
    });
  assert_eq!(sent, Ok(()));
  let (head, data) = front.split_at(front.len() - 9);
  assert_eq!(head[3..10], [1, 4, 0, 0, 0, 3, 0x88]);
  assert_eq!(data, [0, 2, 0xbc, 0, 1, 0, 0, 0, 3]);
  assert!(pair.server.poll_transmit().is_none());
  assert!(pair.server.stream(stream).is_none());
  assert_eq!(pair.server.active_peer_streams(), 0);
  assert_eq!(pair.server.conn_send_window(), 1_048_576 - 700);
}

#[test]
fn a_long_head_goes_out_in_one_run_too() {
  let mut pair = Pair::new(Limits::for_client());
  let long = "~".repeat(40_000);
  let head = [(":status", "200"), ("x-long", long.as_str())];
  for len in [0, 1, 9_000] {
    let stream = pair.get();
    assert_eq!(pair.whole(stream, &head, len), Ok(()));
    pair.feed_client();
    let mut read = vec![Read::Head(stream, fields(&head))];
    if len > 0 {
      read.push(Read::Data(stream, len, true));
    }
    assert_eq!(pair.read, read);
    pair.read.clear();
  }
}

#[test]
fn the_bound_of_a_head_counts_each_of_its_frames() {
  // Two updates of the table's size, with 6 octets each.
  assert!(max_head_len(0, 0) >= FRAME_HEADER_LEN + 12);
  for frames in 1..=5 {
    let octets = frames * 16_384;
    assert!(max_head_len(octets - 100, 1) >= octets - 100 + frames * FRAME_HEADER_LEN);
    assert!(max_head_len(octets, 1) >= octets + (frames + 1) * FRAME_HEADER_LEN);
  }
  assert_eq!(max_head_len(usize::MAX, 1), usize::MAX);
  assert_eq!(max_head_len(1, usize::MAX), usize::MAX);
}

/// A block without a field still says what the peer has made of the size of the table, in one
/// update or in two.
#[test]
fn an_empty_block_has_its_bound_too() {
  let none: [(&str, &str); 0] = [];
  for (sizes, updates) in [(&[0][..], 1), (&[0, 100][..], 3)] {
    let mut pair = Pair::new(Limits::for_client());
    let stream = pair.get();
    let sent = pair
      .server
      .send_response(stream, &[(":status", "200")], false);
    sent.expect("the head");
    pair.feed_client();
    for &size in sizes {
      let update = SettingsUpdate::new().with_header_table_size(size);
      pair.client.update_settings(update).expect("settings");
      pair.feed_server();
      pair.feed_client();
    }

    let sent = pair.server.send_trailers(stream, &none);
    sent.expect("the trailers");
    let mut run = Vec::new();
    drain(&mut pair.server, &mut run);
    assert_eq!(run.len(), FRAME_HEADER_LEN + updates);
    let most = max_head_len(0, 0);
    assert!(run.len() <= most, "{} and not {most}", run.len());
  }
}

/// Each error leaves the server as it was. Then the two calls answer, and the client reads that
/// answer and the next ones right.
#[test]
fn an_error_changes_nothing() {
  let limits = Limits::for_client()
    .with_initial_window_size(50)
    .expect("window")
    .with_max_header_list_size(2_000);
  let long = "~".repeat(2_000);
  let ok: &[(&str, &str)] = &[(":status", "200"), ("x-new", "1")];
  let too_long: &[(&str, &str)] = &[(":status", "200"), ("x-new", "1"), ("x-long", &long)];
  for (head, len, error) in [
    (ok, 51, Error::FlowControlBlocked),
    (ok, usize::MAX, Error::FlowControlBlocked),
    (too_long, 1, Error::HeaderListTooLarge),
  ] {
    let mut pair = Pair::new(limits);
    let stream = pair.get();
    let before = pair.look(&[stream]);
    assert_eq!(pair.whole(stream, head, len), Err(error));
    assert_eq!(pair.look(&[stream]), before);
    answers_go_on(&mut pair, stream);
  }

  let interim: &[(&str, &str)] = &[(":status", "103"), ("x-new", "1")];
  let late_status: &[(&str, &str)] = &[("x-new", "1"), (":status", "200")];
  let three: &[(&str, &str)] = &[(":status", "200"), ("x-new", "1"), ("content-length", "3")];
  let no_body: &[(&str, &str)] = &[(":status", "204"), ("x-new", "1")];
  let not_a_name: &[(&str, &str)] = &[(":status", "200"), ("x-new", "1"), ("X-Big", "1")];
  for (head, len) in [
    (interim, 0),
    (interim, 1),
    (late_status, 1),
    (three, 0),
    (three, 2),
    (no_body, 1),
    (not_a_name, 1),
  ] {
    let mut pair = Pair::new(limits);
    let stream = pair.get();
    let before = pair.look(&[stream]);
    let error = pair.whole(stream, head, len).expect_err("not an answer");
    let is_known = matches!(error, Error::InvalidState(_) | Error::InvalidHeaders(_));
    assert!(is_known, "{head:?} {len}: {error:?}");
    assert_eq!(pair.look(&[stream]), before);
    answers_go_on(&mut pair, stream);
  }

  // Something waits, and the transport takes nothing.
  let mut pair = Pair::new(limits);
  let stream = pair.get();
  pair.server.send_ping([7; 8]).expect("ping");
  let before = pair.look(&[stream]);
  assert_eq!(pair.whole(stream, ok, 1), Err(Error::WouldBlock));
  assert_eq!(pair.look(&[stream]), before);
  pair.feed_client();
  let mut seen = Vec::new();
  let sent = pair
    .server
    .send_whole_response(stream, &ok, longest(ok), 1, |run| {
      seen = run.to_vec();
      false
    });
  assert_eq!(sent, Err(Error::WouldBlock));
  assert!(seen.ends_with(&[0, 0, 1, 0, 1, 0, 0, 0, 1]), "{seen:?}");
  assert_eq!(pair.look(&[stream]), before);
  answers_go_on(&mut pair, stream);

  // The caller has said less than the head takes.
  let mut pair = Pair::new(limits);
  let stream = pair.get();
  let before = pair.look(&[stream]);
  let sent = pair
    .server
    .send_whole_response(stream, &ok, FRAME_HEADER_LEN, 1, |_| true);
  assert!(matches!(sent, Err(Error::InvalidState(_))), "{sent:?}");
  assert_eq!(pair.look(&[stream]), before);
  answers_go_on(&mut pair, stream);

  // A stream that is gone, and one that never was.
  assert_eq!(pair.whole(stream, ok, 1), Err(Error::Closed));
  let unknown = pair.whole(sid(99), ok, 1);
  assert!(matches!(unknown, Err(Error::InvalidState(_))));
}

/// Answers `stream` in two steps, and two more requests in one.
fn answers_go_on(pair: &mut Pair, stream: StreamId) {
  let head = [(":status", "200"), ("x-new", "1"), ("x-other", "2")];
  assert_eq!(pair.in_two(stream, &head, 50), Ok(50));
  let second = pair.get();
  assert_eq!(pair.whole(second, &head, 50), Ok(()));
  let third = pair.get();
  assert_eq!(pair.whole(third, &head, 0), Ok(()));
  pair.read.clear();
  pair.feed_client();
  let read = [
    Read::Head(stream, fields(&head)),
    Read::Data(stream, 50, true),
    Read::Head(second, fields(&head)),
    Read::Data(second, 50, true),
    Read::Head(third, fields(&head)),
  ];
  assert_eq!(pair.read, read);
}

#[test]
fn a_connection_that_is_over_answers_nothing() {
  let mut server = Connection::<Server>::new(Limits::for_server());
  let head = [(":status", "200")];
  let early = server.send_whole_response(sid(1), &head, longest(&head), 0, |_| true);
  assert!(matches!(early, Err(Error::InvalidState(_))));

  let mut pair = Pair::new(Limits::for_client());
  let stream = pair.get();
  // A frame of the peer's on a stream that it may not open.
  let broken = pair
    .server
    .handle_bytes(&[0, 0, 0, 0, 0, 0, 0, 0, 9], |_| {});
  assert_eq!(broken, Err(Error::Protocol(H2Error::ProtocolError)));
  assert_eq!(
    pair.whole(stream, &[(":status", "200")], 0),
    Err(Error::Closed)
  );
}

/// The body of the request still comes: the stream lives on, and its answer is over.
#[test]
fn an_answer_in_front_of_the_requests_end_keeps_the_stream() {
  let mut pair = Pair::new(Limits::for_client());
  let stream = pair.client.send_request(&request("POST"), false);
  let stream = stream.expect("request");
  pair.feed_server();
  assert_eq!(pair.whole(stream, &[(":status", "200")], 5), Ok(()));
  assert!(pair.server.stream(stream).is_some());
  assert_eq!(pair.server.active_peer_streams(), 1);
  let more = pair.server.start_data(stream, 1, true);
  assert!(matches!(more, Err(Error::InvalidState(_))));
  let again = pair.whole(stream, &[(":status", "200")], 5);
  assert!(matches!(again, Err(Error::InvalidState(_))));

  let end = pair.client.start_data(stream, 0, true).expect("the end");
  let taken = pair.server.handle_bytes(end.header(), |_| {});
  assert_eq!(taken, Ok(9));
  assert!(pair.server.stream(stream).is_none());
  assert_eq!(pair.server.active_peer_streams(), 0);
}

#[derive(Debug, Clone)]
enum Step {
  /// A request, and whether its body still comes.
  Request {
    is_head: bool,
    is_open: bool,
  },
  Answer {
    which: usize,
    status: &'static str,
    len: usize,
    length: Length,
    /// A field that few answers have in common.
    extra: usize,
  },
  /// The client raises a window: that of the connection, or of a stream.
  Credit(Option<usize>, u32),
  /// Other settings of the client: its window for a stream, its table, its longest frame.
  Settings(u32, u32, u32),
  Ping,
  /// What waits goes to the client.
  Read,
}

/// What `content-length` says.
#[derive(Debug, Copy, Clone)]
enum Length {
  Unsaid,
  Right,
  Any(usize),
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
  let len = prop_oneof![
    3 => 0..=300usize,
    1 => 16_380..=16_390usize,
    1 => 0..=40_000usize,
  ];
  let length = prop_oneof![
    3 => Just(Length::Unsaid),
    3 => Just(Length::Right),
    1 => (0..=300usize).prop_map(Length::Any),
  ];
  let status = prop::sample::select(vec!["200", "200", "200", "404", "204", "304", "103"]);
  let answer = (0..8usize, status, len, length, 0..6usize);
  let answer = answer.prop_map(|(which, status, len, length, extra)| Step::Answer {
    which,
    status,
    len,
    length,
    extra,
  });
  let settings = (
    prop_oneof![0..=300u32, 0..=100_000u32],
    prop::sample::select(vec![0u32, 60, 200, 4_096]),
    prop::sample::select(vec![16_384u32, 20_000]),
  );
  let step = prop_oneof![
    6 => (any::<bool>(), prop::bool::weighted(0.1))
      .prop_map(|(is_head, is_open)| Step::Request { is_head, is_open }),
    8 => answer,
    2 => (prop::option::of(0..8usize), 1..=40_000u32)
      .prop_map(|(which, octets)| Step::Credit(which, octets)),
    1 => settings.prop_map(|(window, table, frame)| Step::Settings(window, table, frame)),
    1 => Just(Step::Ping),
    4 => Just(Step::Read),
  ];
  prop::collection::vec(step, 1..=MAX_STEPS)
}

const MAX_STEPS: usize = if cfg!(miri) { 12 } else { 40 };

/// Runs `steps` on two pairs that differ in this alone: one server answers in one step
/// wherever it can, and the other always in two.
fn agree(steps: &[Step]) -> Result<(), TestCaseError> {
  let limits = Limits::for_client()
    .with_connection_window_size(65_535)
    .and_then(|limits| limits.with_initial_window_size(20_000))
    .and_then(|limits| limits.with_max_frame_size(20_000))
    .expect("limits");
  let (mut one, mut two) = (Pair::new(limits), Pair::new(limits));
  let mut streams = Vec::new();
  // A head that was encoded and then taken back may have cost the table entries. From then on
  // the heads have other octets, and say the same.
  let mut has_undone = false;
  for step in steps {
    match *step {
      Step::Request { is_head, is_open } => {
        let head = request(if is_head { "HEAD" } else { "GET" });
        let stream = one.client.send_request(&head, !is_open);
        prop_assert_eq!(&two.client.send_request(&head, !is_open), &stream);
        streams.extend(stream.ok());
      }
      Step::Answer {
        which,
        status,
        len,
        length,
        extra,
      } => {
        let Some(&stream) = streams.iter().rev().nth(which) else {
          continue;
        };
        let text = match length {
          Length::Unsaid => None,
          Length::Right => Some(len.to_string()),
          Length::Any(n) => Some(n.to_string()),
        };
        let extra = "x".repeat(extra * 20);
        let mut head = vec![
          (":status", status),
          ("server", "fulmar"),
          ("x-extra", extra.as_str()),
        ];
        head.extend(text.as_deref().map(|text| ("content-length", text)));

        let waits = one.server.poll_transmit().is_some();
        prop_assert_eq!(two.server.poll_transmit().is_some(), waits);
        let before = one.look(&streams);
        let whole = one.whole(stream, &head, len);
        prop_assert_eq!(whole == Err(Error::WouldBlock), waits);
        if let Err(error) = whole {
          prop_assert_eq!(one.look(&streams), before);
          has_undone |= matches!(error, Error::InvalidState(_) | Error::InvalidHeaders(_));
          let sent = one.in_two(stream, &head, len);
          prop_assert_eq!(&two.in_two(stream, &head, len), &sent);
          match error {
            Error::WouldBlock => {}
            // The two calls send a part of it, or nothing but the head.
            Error::FlowControlBlocked => prop_assert!(sent != Ok(len)),
            _ => prop_assert!(sent.is_err(), "{:?} but {:?}", error, sent),
          }
        } else {
          prop_assert_eq!(two.in_two(stream, &head, len), Ok(len));
        }
      }
      Step::Credit(which, octets) => {
        let stream = which.and_then(|which| streams.iter().rev().nth(which).copied());
        let [granted, as_granted] = [&mut one, &mut two].map(|pair| match stream {
          Some(stream) => pair.client.grant_stream_window(stream, octets),
          None => pair.client.grant_connection_window(octets),
        });
        prop_assert_eq!(granted, as_granted);
      }
      Step::Settings(window, table, frame) => {
        let update = SettingsUpdate::new()
          .with_header_table_size(table)
          .with_initial_window_size(window)
          .and_then(|update| update.with_max_frame_size(frame))
          .expect("settings");
        let asked = one.client.update_settings(update);
        prop_assert_eq!(two.client.update_settings(update), asked);
      }
      Step::Ping => {
        let asked = one.client.send_ping([1; 8]);
        prop_assert_eq!(two.client.send_ping([1; 8]), asked);
      }
      Step::Read => {
        one.feed_client();
        two.feed_client();
      }
    }
    if !matches!(step, Step::Read) {
      one.feed_server();
      two.feed_server();
    }
    if !has_undone {
      prop_assert_eq!(&one.out, &two.out);
    }
    prop_assert_eq!(one.look(&streams), two.look(&streams));
    prop_assert_eq!(&one.read, &two.read);
  }
  one.feed_client();
  two.feed_client();
  prop_assert_eq!(&one.read, &two.read);
  prop_assert_eq!(one.server.fatal_error(), None);
  prop_assert_eq!(one.client.fatal_error(), None);
  Ok(())
}

proptest! {
  #![proptest_config(ProptestConfig {
    cases: if cfg!(miri) { 4 } else { 256 },
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn one_step_does_what_two_do(steps in steps()) {
    agree(&steps)?;
  }
}
