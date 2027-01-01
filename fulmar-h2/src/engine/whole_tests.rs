//! Answers that go out in one step, beside the same answers in the four calls that it replaces.

use super::tests::peer::{
  ClientPeer, minimal_get_block, raw_headers_frame, raw_priority_update, raw_rst_stream,
  raw_settings, raw_window_update,
};
use crate::{
  Options, Reason,
  engine::{
    BodyRule, Engine, Fault, Inbound, OwedGoAway, SendRefused, Server, Stage, Stats, StreamKey,
    head::ResponseHeaders,
    memory::{AllowOnDrop, allow_all, refuse_after},
    slot::{
      FLAG_COUNTED_CONCURRENCY, FLAG_REQ_METHOD_HEAD, FLAG_SHARES, PendingFailure, RecvState,
      SendState, Slot, SlotHead,
    },
  },
};
use fulmar_proto::{
  BodyLength, Bytes, ErrorKind, Fields, ResponseHead, RetryClass, StatusCode, Timeouts,
};
use h2_proto::{
  CLIENT_CONNECTION_PREFACE, FRAME_HEADER_LEN, H2Error, Limits, Setting, SettingsUpdate, StreamId,
  frame::{FrameType, SETTING_HEADER_TABLE_SIZE, SETTING_INITIAL_WINDOW_SIZE, decode_header},
};
use http_semantics::priority::Priority;
use proptest::{collection::vec, prelude::*};
use std::{
  alloc::Global,
  cell::RefCell,
  collections::{BTreeMap, BTreeSet},
  io::IoSlice,
  mem,
  num::NonZeroUsize,
  time::{Duration, Instant},
};

/// The windows that the client's own core knows. What the server may send is said by frames that
/// this core does not see, so that it refuses nothing.
const WIDE: u32 = (1 << 31) - 1;

/// Cuts `wire` into its whole frames.
fn frames(mut wire: &[u8]) -> Vec<&[u8]> {
  let mut frames = Vec::new();
  while let Some(header) = wire.get(..FRAME_HEADER_LEN) {
    let header = decode_header(header).expect("a frame's header");
    let Some((frame, rest)) = wire.split_at_checked(FRAME_HEADER_LEN + header.length() as usize)
    else {
      break;
    };
    frames.push(frame);
    wire = rest;
  }
  frames
}

/// The stream and the type of a frame.
fn kind(frame: &[u8]) -> (StreamId, FrameType) {
  let header = decode_header(&frame[..FRAME_HEADER_LEN]).expect("a frame's header");
  (header.stream_id(), header.frame_type())
}

fn is_data(frame: &[u8]) -> bool {
  kind(frame).1 == FrameType::Data
}

fn head(status: u16) -> ResponseHead {
  let mut head = ResponseHead::new(StatusCode::new(status).expect("a status"));
  head
    .fields_mut()
    .append("content-type", b"text/plain")
    .expect("a field");
  head
}

/// [`head`] with more fields, each with a value of so many octets.
fn long_head(status: u16, more: &[(&str, usize)]) -> ResponseHead {
  let mut head = head(status);
  for &(name, len) in more {
    let added = head.fields_mut().append(name, vec![b'~'; len]);
    added.expect("a field");
  }
  head
}

fn body_of(id: StreamId, len: usize) -> Vec<u8> {
  (0..len).map(|at| (at as u8) ^ (id.get() as u8)).collect()
}

/// What both ways agree on as soon as they have sent the same frames. One of them may stop reading
/// a little earlier.
#[derive(Debug, PartialEq)]
struct State {
  stage: Stage,
  stats: Stats,
  counted: usize,
  streams: usize,
  window: u32,
  clocks: [bool; 5],
}

/// A server's engine, its client, and the transport between them.
struct Side {
  engine: Engine<Server, Bytes>,
  client: ClientPeer,
  now: Instant,
  /// The key of each request that the engine has handed out.
  keys: BTreeMap<StreamId, StreamKey>,
  /// All octets that have joined the batch so far.
  wire: Vec<u8>,
  /// How many octets of `wire` were looked through.
  seen: usize,
  /// The header blocks in `wire`, in the order in which they were encoded.
  blocks: Vec<(StreamId, Vec<u8>)>,
  /// The streams whose head is not in `wire` yet.
  waiting: BTreeSet<StreamId>,
  /// Where the last `DATA` ends.
  data_end: u64,
  /// What the transport had taken when the first `DATA` that waits in the batch joined it.
  data_since: u64,
  /// What the transport has taken and not passed on.
  held: Vec<u8>,
  exposed: u64,
  /// How many answers went out in one step.
  whole: usize,
}

impl Side {
  /// A connection that is open, and whose client gives each stream `window` octets.
  fn new(options: &Options, now: Instant, window: u32, step_by_step: bool) -> Self {
    let window = Setting::new(SETTING_INITIAL_WINDOW_SIZE, window);
    Self::with_settings(options, now, &[window], step_by_step)
  }

  fn with_settings(
    options: &Options,
    now: Instant,
    settings: &[Setting],
    step_by_step: bool,
  ) -> Self {
    let limits = Limits::for_client()
      .with_max_header_list_size(1 << 20)
      .with_initial_window_size(WIDE)
      .and_then(|limits| limits.with_connection_window_size(WIDE))
      .expect("windows");
    let mut client = ClientPeer::with_limits(limits);
    client.auto_release = false;
    client.tx_buf.clear();
    let mut engine = Engine::<Server, Bytes>::new(options, now).expect("server");
    engine.step_by_step = step_by_step;
    engine.set_date(*b"Sat, 02 Jan 2027 00:00:00 GMT");
    let mut side = Self {
      engine,
      client,
      now,
      keys: BTreeMap::new(),
      wire: Vec::new(),
      seen: 0,
      blocks: Vec::new(),
      waiting: BTreeSet::new(),
      data_end: 0,
      data_since: 0,
      held: Vec::new(),
      exposed: 0,
      whole: 0,
    };
    let mut hello = Vec::from(CLIENT_CONNECTION_PREFACE);
    hello.extend_from_slice(&raw_settings(settings));
    side.look();
    side.read(&hello);
    side.flush();
    assert_eq!(side.engine.stage(), Stage::Open);
    side
  }

  fn batch(&self) -> Vec<u8> {
    let mut slices = [IoSlice::new(&[]); 256];
    let count = self.engine.outbound().slices(&mut slices);
    let mut batch = Vec::with_capacity(self.engine.outbound().len());
    for slice in &slices[..count] {
      batch.extend_from_slice(slice);
    }
    assert_eq!(batch.len(), self.engine.outbound().len());
    batch
  }

  /// Looks at what has joined the batch since the last look.
  fn look(&mut self) {
    let engine = &self.engine;
    assert_eq!(engine.counted_streams, engine.slow_counted_streams());
    let burst = engine.options.write_burst();
    assert!(engine.out.len() <= burst + FRAME_HEADER_LEN);

    let batch = self.batch();
    let new = self.engine.out.end() as usize - self.wire.len();
    self.wire.extend_from_slice(&batch[batch.len() - new..]);
    let taken = self.engine.out.taken();
    for frame in frames(&self.wire[self.seen..]) {
      self.seen += frame.len();
      let (id, frame_type) = kind(frame);
      let payload = &frame[FRAME_HEADER_LEN..];
      match frame_type {
        FrameType::Headers => {
          self.waiting.remove(&id);
          self.blocks.push((id, payload.to_vec()));
        }
        FrameType::Continuation => {
          let (_, block) = self.blocks.last_mut().expect("the block's first frame");
          block.extend_from_slice(payload);
        }
        FrameType::Data => {
          assert_eq!(self.exposed, taken, "the transport holds what it has taken");
          if self.data_end <= taken {
            self.data_since = taken;
          }
          assert_eq!(self.data_since, taken, "`DATA` behind half a batch of it");
          self.data_end = self.seen as u64;
        }
        _ => {}
      }
    }

    // A head that finds no room in the core's queue is encoded again later, and that may cost the
    // encoder's table entries in both ways. No test here fills that queue.
    for &key in self.engine.owing.items() {
      let head = self.engine.streams.get(key).map(|slot| &slot.head);
      assert!(!matches!(head, Some(SlotHead::Response(_))), "a head waits");
    }
  }

  fn still_reads(&self) -> bool {
    !matches!(self.engine.stage(), Stage::Closing | Stage::Closed)
  }

  /// The engine reads `input`, unless it reads nothing any more.
  fn read(&mut self, input: &[u8]) {
    if !self.still_reads() {
      return;
    }
    let mut keys = Vec::new();
    self
      .engine
      .receive(self.now, input, |item| {
        if let Inbound::Request(request) = item {
          keys.push(request.key());
        }
      })
      .expect("an honest client");
    for key in keys {
      let id = self.engine.streams.id(key).expect("an open stream");
      self.keys.insert(id, key);
    }
    self.look();
  }

  /// `count` requests, which the engine reads at once.
  fn ask(&mut self, count: usize, method: &str, priority: Option<&str>) -> Vec<StreamId> {
    let mut fields = vec![
      (b":method".to_vec(), method.as_bytes().to_vec()),
      (b":scheme".to_vec(), b"https".to_vec()),
      (b":authority".to_vec(), b"a.example".to_vec()),
      (b":path".to_vec(), b"/".to_vec()),
    ];
    if let Some(priority) = priority {
      fields.push((b"priority".to_vec(), priority.as_bytes().to_vec()));
    }
    let mut ids = Vec::new();
    for _ in 0..count {
      let id = self.client.send_request_head(&fields, true);
      ids.push(id.expect("a request"));
    }
    let octets = self.client.take_tx();
    self.read(&octets);
    ids
  }

  fn set(&mut self, setting: Setting) {
    if !self.still_reads() {
      return;
    }
    // The client's core has to await the acknowledgement.
    let wide = SettingsUpdate::new().with_initial_window_size(WIDE);
    self.client.update_settings(wide.expect("a window"));
    self.client.tx_buf.clear();
    self.read(&raw_settings(&[setting]));
  }

  /// Gives each stream a window of `octets`, whatever it has used of it.
  fn set_window(&mut self, octets: u32) {
    self.set(Setting::new(SETTING_INITIAL_WINDOW_SIZE, octets));
  }

  /// Answers as the connection's task does: in one step if the engine can, otherwise in the four
  /// calls.
  fn answer(&mut self, id: StreamId, head: &ResponseHead, body: &[u8]) {
    let (now, key) = (self.now, self.keys[&id]);
    let length = BodyLength::Exact(body.len() as u64);
    let in_hand = Bytes::copy_from_slice(body);
    self.waiting.insert(id);
    match self.engine.respond_whole(now, key, head, length, in_hand) {
      Ok(()) => {
        self.whole += 1;
        self.look();
        let (_, block) = self.blocks.last().expect("a head");
        assert!(FRAME_HEADER_LEN + block.len() <= ResponseHeaders::max_len(head));
      }
      Err(back) => {
        assert_eq!(&back[..], body);
        let rule = self
          .engine
          .respond(now, key, head.clone(), length, body.is_empty());
        if rule == Ok(BodyRule::Send) && !body.is_empty() {
          self.engine.send(now, key, back).expect("send");
          self.engine.finish(now, key, None).expect("finish");
        }
        self.engine.release(now, key);
      }
    }
    self.look();
  }

  /// Begins an answer whose body comes in pieces.
  fn begin(&mut self, id: StreamId) {
    let key = self.keys[&id];
    self.waiting.insert(id);
    self
      .engine
      .respond(self.now, key, head(200), BodyLength::Unknown, false)
      .expect("respond");
    self.look();
  }

  fn piece(&mut self, id: StreamId, len: usize) {
    let (key, body) = (self.keys[&id], Bytes::from(body_of(id, len)));
    self.engine.send(self.now, key, body).expect("send");
    self.look();
  }

  fn end(&mut self, id: StreamId, trailers: bool) {
    let key = self.keys[&id];
    let trailers = trailers.then(|| {
      let mut fields = Fields::new();
      fields.append("x-end", b"1").expect("a field");
      fields
    });
    self.engine.finish(self.now, key, trailers).expect("finish");
    self.engine.release(self.now, key);
    self.look();
  }

  /// One write of the connection's task. The transport takes at most `most` octets of the batch,
  /// and passes on what it has or holds it.
  fn write(&mut self, most: usize, passes_on: bool) {
    self.engine.fill(self.now);
    self.look();
    let batch = self.batch();
    let took = most.min(batch.len());
    self.engine.taken(took).expect("taken");
    self.held.extend_from_slice(&batch[..took]);
    if passes_on {
      self.exposed = self.engine.out.taken();
    }
    self.engine.written(self.now, self.exposed, self.exposed);
    self.look();
    assert!(!self.engine.owes_settle);

    if passes_on {
      let passed = mem::take(&mut self.held);
      self.client.feed(&passed).expect("an honest server");
      assert_eq!(self.client.conn_error, None);
      let reply = self.client.take_tx();
      if !reply.is_empty() {
        self.read(&reply);
      }
    }
  }

  /// Writes until the engine has nothing more.
  fn flush(&mut self) {
    for _ in 0..1_000 {
      // `DATA` may wait for the end of the batch, so the last round begins without one.
      let (was_quiet, before) = (self.is_quiet(), self.wire.len());
      self.write(usize::MAX, true);
      if was_quiet && self.is_quiet() && self.wire.len() == before {
        return;
      }
    }
    panic!("the engine does not stop writing");
  }

  /// Whether the client has read all that the engine has said.
  fn is_quiet(&self) -> bool {
    self.engine.out.is_empty() && self.held.is_empty() && !self.engine.owes_settle
  }

  /// The header blocks in front of the first trailers.
  fn heads(&self) -> &[(StreamId, Vec<u8>)] {
    let mut seen = BTreeSet::new();
    let heads = self.blocks.iter().take_while(|(id, _)| seen.insert(*id));
    &self.blocks[..heads.count()]
  }

  fn sorted_frames(&self) -> Vec<&[u8]> {
    let mut frames = frames(&self.wire);
    frames.sort_unstable();
    frames
  }

  fn state(&self) -> State {
    let engine = &self.engine;
    State {
      stage: engine.stage(),
      stats: Stats {
        received: 0,
        round_trip: None,
        ..engine.stats()
      },
      counted: engine.counted_streams,
      streams: engine.streams.len(),
      // Who reads nothing any more hears of no new window.
      window: if self.still_reads() {
        engine.core.conn_send_window_available()
      } else {
        0
      },
      clocks: [
        engine.conn_write.runs(),
        engine.conn_window_clock.runs(),
        engine.idle.runs(),
        engine.request_head.runs(),
        engine.drain.runs(),
      ],
    }
  }

  /// All that an answer to `key` could change.
  fn snapshot(&self, key: StreamKey) -> String {
    let engine = &self.engine;
    let id = engine.streams.id(key);
    let window = id
      .and_then(|id| engine.core.stream(id))
      .map(|stream| stream.send_window_available());
    let flags = engine.streams.get(key).map(|slot| slot.flags);
    format!(
      "{:?}",
      (
        (self.state(), self.batch(), engine.deadline()),
        (id, window, flags),
        (engine.data_end, engine.batch_from, engine.owes_settle),
        (engine.owing.items(), engine.ended.items()),
        engine.scheduler.most_urgent_open(),
      )
    )
  }
}

/// Runs `script` on a connection that answers in one step where it can, and on one that never does.
fn both(
  options: &Options,
  window: u32,
  now: Instant,
  script: impl Fn(&mut Side) -> StreamId,
) -> [Side; 2] {
  let [(one, id), (two, _)] = [false, true].map(|step_by_step| {
    let mut side = Side::new(options, now, window, step_by_step);
    let id = script(&mut side);
    (side, id)
  });
  assert_eq!(two.whole, 0);
  assert!(one.client.streams[&id].end_stream);
  assert_eq!(one.client.streams[&id], two.client.streams[&id]);
  [one, two]
}

#[test]
fn one_answer_makes_the_same_octets() {
  let now = Instant::now();
  let mut cases = Vec::new();
  let edges: [usize; 13] = [
    0, 1, 1_023, 1_024, 1_025, 2_047, 2_048, 2_049, 4_000, 16_300, 16_383, 16_384, 16_385,
  ];
  for (burst, vectored) in [(16_384, true), (65_536, true), (65_536, false)] {
    for record in [None, Some(1_024), Some(4_096), Some(16_367)] {
      for len in edges {
        for window in [len.saturating_sub(1), len, 65_535] {
          cases.push((burst, vectored, record, 0, len, window));
          cases.push((burst, vectored, record, 7, len, window));
        }
      }
    }
  }
  // The last octet that fits into the batch is among these, for the head as it is and for the
  // longest that it could be.
  for len in (16_080..=16_120).chain(16_320..=16_360) {
    cases.push((16_384, true, None, 0, len, 65_535));
  }

  let mut at_once = 0;
  for case in cases {
    let (burst, vectored, record, before, len, window) = case;
    let options = Options::server()
      .with_write_burst(burst)
      .with_keep_alive(None);
    let first = RefCell::new(Vec::new());
    let [one, two] = both(&options, window as u32, now, |side| {
      side
        .engine
        .set_record_size(record.and_then(NonZeroUsize::new));
      side.engine.set_vectored(vectored);
      // Heads without a body in front of it move its frame against the records.
      let ids = side.ask(before + 1, "GET", None);
      let start = side.wire.len();
      for &id in &ids[..before] {
        side.answer(id, &head(204), &[]);
      }
      let id = ids[before];
      side.answer(id, &head(200), &body_of(id, len));
      side.write(usize::MAX, true);
      first.borrow_mut().push(side.wire[start..].to_vec());
      side.set_window(65_535);
      side.flush();
      id
    });
    assert_eq!(one.wire, two.wire, "{case:?}");

    // The first write in the four calls says whether the answer is one frame and its head.
    let first = first.into_inner();
    let sent = frames(&first[1]);
    let data: Vec<_> = sent.iter().filter(|frame| is_data(frame)).collect();
    let fits = match data[..] {
      [] => len == 0,
      [frame] => frame.len() == FRAME_HEADER_LEN + len,
      _ => false,
    };
    // The engine decides before it knows how long the head is.
    let end = first[1].len() + 300;
    let from: usize = sent[..before].iter().map(|frame| frame.len()).sum();
    let record_end = record.map_or(usize::MAX, |record| {
      (from + FRAME_HEADER_LEN + 1_024).next_multiple_of(record)
    });
    let has_room = fits && end <= burst && (len <= 1_024 || end <= record_end);
    if one.whole == before {
      assert!(!has_room, "{case:?}");
    } else {
      assert_eq!(one.whole, before + 1, "{case:?}");
      assert!(fits, "{case:?}");
      at_once += 1;
    }
  }
  assert!(at_once > 200, "only {at_once} answers went out in one step");
}

/// The head of the second answer fits into the core's queue because the encoder's table has the
/// long field of the first one. That is still so when the answer does not go out in one step.
#[test]
fn a_declined_answer_still_goes_out() {
  let [one, two] = both(&Options::server(), 65_535, Instant::now(), |side| {
    let ids = side.ask(2, "GET", None);
    let first = long_head(200, &[("x-a", 2_500)]);
    side.answer(ids[0], &first, &body_of(ids[0], 4_096));
    side.flush();
    let second = long_head(200, &[("x-a", 2_500), ("x-b", 2_500), ("x-c", 61_000)]);
    side.answer(ids[1], &second, &body_of(ids[1], 4_096));
    side.flush();
    ids[1]
  });
  assert_eq!(one.whole, 1);
  assert_eq!(one.wire, two.wire);
}

/// An answer that does not go out in one step takes as many octets as if nobody had tried, and so
/// do those behind it: the encoder's table has lost nothing.
#[test]
fn a_declined_answer_costs_the_table_nothing() {
  for (burst, record, len, goes_at_once) in [
    // The batch ends in the body.
    (16_384, None, 10_000, true),
    (16_384, None, 13_900, false),
    (16_384, None, 16_374, false),
    // A TLS record does.
    (65_536, Some(1_024), 1_000, true),
    (65_536, Some(1_024), 4_000, false),
    (65_536, Some(4_096), 1_000, true),
    (65_536, Some(4_096), 1_700, false),
    (65_536, Some(16_367), 10_000, true),
    (65_536, Some(16_367), 13_900, false),
  ] {
    let about = format!("{burst} {record:?} {len}");
    let options = Options::server()
      .with_write_burst(burst)
      .with_keep_alive(None);
    let [one, two] = both(&options, 65_535, Instant::now(), |side| {
      side
        .engine
        .set_record_size(record.and_then(NonZeroUsize::new));
      let ids = side.ask(3, "GET", None);
      let answers = [
        (long_head(200, &[("x-a", 2_500)]), 10),
        (long_head(200, &[("x-a", 2_500), ("x-b", 2_500)]), len),
        (long_head(200, &[("x-b", 2_500)]), 10),
      ];
      for (&id, (head, len)) in ids.iter().zip(answers) {
        side.answer(id, &head, &body_of(id, len));
        side.flush();
      }
      ids[2]
    });
    assert_eq!(one.whole, if goes_at_once { 3 } else { 2 }, "{about}");
    assert_eq!(one.wire, two.wire, "{about}");
    assert_eq!(one.state(), two.state(), "{about}");
  }
}

#[test]
fn each_status_makes_the_same_octets() {
  let now = Instant::now();
  for method in ["GET", "HEAD"] {
    for status in [200, 204, 304, 404] {
      for len in [0, 5] {
        let [one, two] = both(&Options::server(), 65_535, now, |side| {
          let id = side.ask(1, method, None)[0];
          side.answer(id, &head(status), &body_of(id, len));
          side.flush();
          id
        });
        assert_eq!(one.whole, 1, "{method} {status} {len}");
        assert_eq!(one.wire, two.wire, "{method} {status} {len}");
        assert_eq!(one.state(), two.state(), "{method} {status} {len}");
      }
    }
  }
}

#[test]
fn each_body_stands_behind_its_head() {
  let mut side = Side::new(&Options::server(), Instant::now(), 65_535, false);
  let ids = side.ask(3, "GET", None);
  let start = side.wire.len();
  for &id in &ids {
    side.answer(id, &head(200), &body_of(id, 100));
  }
  assert_eq!(side.whole, 3);
  assert!(side.engine.streams.is_empty());
  assert_eq!(side.engine.stats().open(), 0);

  let order: Vec<_> = frames(&side.wire[start..]).into_iter().map(kind).collect();
  let want: Vec<_> = ids
    .iter()
    .flat_map(|&id| [(id, FrameType::Headers), (id, FrameType::Data)])
    .collect();
  assert_eq!(order, want);

  side.flush();
  for id in ids {
    assert_eq!(side.client.streams[&id].data, body_of(id, 100));
  }
}

struct Case {
  name: &'static str,
  before: fn(&mut Side, &[StreamId]),
  head: ResponseHead,
  length: BodyLength,
  len: usize,
}

fn case(name: &'static str, before: fn(&mut Side, &[StreamId])) -> Case {
  Case {
    name,
    before,
    head: head(200),
    length: BodyLength::Exact(5),
    len: 5,
  }
}

#[test]
fn what_needs_the_four_calls_changes_nothing() {
  let mut priority = head(200);
  priority
    .fields_mut()
    .append("priority", b"u=3")
    .expect("a field");
  let cases = [
    case("a `GOAWAY` is owed", |side, _| {
      side.engine.owes_goaway = Some(OwedGoAway::BeginGraceful([7; 8]));
    }),
    case("a `PING` is owed", |side, _| {
      side.engine.owes_ping = Some([7; 8]);
    }),
    case("another stream owes something", |side, ids| {
      let key = side.keys[&ids[0]];
      side.engine.owing.push(key).expect("memory");
    }),
    case("the end of another body waits", |side, ids| {
      side.begin(ids[0]);
      side.end(ids[0], false);
    }),
    case("another body waits", |side, ids| {
      side.begin(ids[0]);
      side.piece(ids[0], 10);
    }),
    case("a more urgent stream is open", |side, _| {
      side.ask(1, "GET", Some("u=2"));
    }),
    case("an answer was given", |side, ids| side.begin(ids[1])),
    case("the stream is gone", |side, ids| {
      side.answer(ids[1], &head(200), b"done");
    }),
    case("part of a batch with `DATA` is taken", |side, ids| {
      side.answer(ids[0], &head(200), &[7; 400]);
      side.write(1, true);
    }),
    case("the transport holds what it has taken", |side, ids| {
      side.answer(ids[0], &head(204), &[]);
      side.write(usize::MAX, false);
    }),
    case("the window of the stream is too small", |side, _| {
      side.set_window(4);
    }),
    Case {
      length: BodyLength::Exact(1_500),
      len: 1_500,
      ..case("the batch has no room", |side, _| {
        for id in side.ask(4, "GET", None) {
          side.answer(id, &head(200), &[7; 16_000]);
        }
      })
    },
    Case {
      length: BodyLength::Exact(4_000),
      len: 4_000,
      ..case("a TLS record ends in the body", |side, _| {
        side.engine.set_record_size(NonZeroUsize::new(1_024));
      })
    },
    Case {
      length: BodyLength::Exact(16_385),
      len: 16_385,
      ..case("the body needs two frames", |_, _| {})
    },
    Case {
      length: BodyLength::Exact(6),
      ..case("the body has another length", |_, _| {})
    },
    Case {
      length: BodyLength::Unknown,
      ..case("the length is not known", |_, _| {})
    },
    Case {
      head: priority,
      ..case("the head has a `priority` line", |_, _| {})
    },
    Case {
      head: head(103),
      ..case("the head is an interim one", |_, _| {})
    },
  ];

  let now = Instant::now();
  for case in cases {
    let name = case.name;
    let mut side = Side::new(&Options::server(), now, 65_535, false);
    let ids = side.ask(2, "GET", None);
    (case.before)(&mut side, &ids);
    let key = side.keys[&ids[1]];
    let before = side.snapshot(key);
    let body = body_of(ids[1], case.len);
    let back = side
      .engine
      .respond_whole(now, key, &case.head, case.length, Bytes::from(body.clone()))
      .expect_err(name);
    assert_eq!(&back[..], &body[..], "{name}");
    assert_eq!(side.snapshot(key), before, "{name}");
  }
}

/// Everything that a slot can hold, owe or wait for keeps its answer from going out in one step.
#[test]
fn a_slot_lacks_its_answer_only() {
  let now = Instant::now();
  let goes_at_once = |change: &dyn Fn(&mut Slot<Global>)| {
    let mut side = Side::new(&Options::server(), now, 65_535, false);
    let id = side.ask(1, "GET", None)[0];
    let key = side.keys[&id];
    change(side.engine.streams.get_mut(key).expect("a slot"));
    let (length, body) = (BodyLength::Exact(2), Bytes::copy_from_slice(b"ok"));
    side
      .engine
      .respond_whole(now, key, &head(200), length, body)
      .is_ok()
  };

  for bit in 0..32 {
    let flag = 1u32 << bit;
    let plain = [FLAG_COUNTED_CONCURRENCY, FLAG_REQ_METHOD_HEAD, FLAG_SHARES].contains(&flag);
    let goes = goes_at_once(&|slot| slot.set_flag(flag, true));
    assert_eq!(goes, plain, "flag {bit}");
  }

  let changes: [fn(&mut Slot<Global>); 9] = [
    |slot| slot.recv_state = RecvState::Body,
    |slot| slot.send_state = SendState::Body,
    |slot| slot.head = SlotHead::Response(head(200)),
    |slot| slot.unread = 1,
    |slot| slot.pending_credit = 1,
    |slot| slot.pending_discard = 1,
    |slot| slot.pending_reset = Some(Reason::Cancel),
    |slot| slot.pending_priority = Some(Priority::DEFAULT),
    |slot| {
      let fault = Fault::new(ErrorKind::Closed, RetryClass::Unknown, None);
      slot.pending_failure = Some(PendingFailure { fault, cause: None });
    },
  ];
  for (at, change) in changes.iter().enumerate() {
    assert!(!goes_at_once(change), "change {at}");
  }
}

#[test]
fn an_answer_that_finds_no_memory_changes_nothing() {
  let _guard = AllowOnDrop;
  let now = Instant::now();
  for len in [0, 400, 2_048] {
    let mut side = Side::new(&Options::server(), now, 65_535, false);
    let id = side.ask(1, "GET", None)[0];
    let key = side.keys[&id];
    // The batch gives its memory back, so that the answer needs some.
    side.engine.out.shrink();
    let (head, body) = (head(200), body_of(id, len));
    let length = BodyLength::Exact(len as u64);
    let mut refused = 0;
    loop {
      let before = side.snapshot(key);
      refuse_after(refused);
      let in_hand = Bytes::from(body.clone());
      let sent = side.engine.respond_whole(now, key, &head, length, in_hand);
      allow_all();
      let Err(back) = sent else {
        break;
      };
      assert_eq!(&back[..], &body[..]);
      assert_eq!(side.snapshot(key), before);
      refused += 1;
    }
    assert!(refused > 0, "{len} octets need memory");

    side.look();
    side.flush();
    let answer = &side.client.streams[&id];
    assert!(answer.end_stream);
    assert_eq!(answer.data, body);
  }
}

#[test]
fn nothing_is_left_of_a_stream_that_was_answered() {
  let mut side = Side::new(&Options::server(), Instant::now(), 65_535, false);
  let id = side.ask(1, "GET", None)[0];
  let (now, key) = (side.now, side.keys[&id]);
  side.answer(id, &head(200), b"ok");
  assert_eq!(side.whole, 1);

  let mut late = raw_window_update(id, 100);
  late.extend_from_slice(&raw_priority_update(id, b"u=0"));
  late.extend_from_slice(&raw_rst_stream(id, H2Error::Cancel));
  side.read(&late);

  let engine = &mut side.engine;
  let again = engine.respond(now, key, head(200), BodyLength::Exact(0), true);
  assert_eq!(again, Err(SendRefused::Gone));
  let sent = engine.send(now, key, Bytes::copy_from_slice(b"more"));
  assert_eq!(sent, Err(SendRefused::Gone));
  assert_eq!(engine.finish(now, key, None), Err(SendRefused::Gone));
  engine.consumed(now, key, 1, true);
  engine.stop_reading(now, key);
  engine.reset(now, key, Reason::Cancel);
  engine.release(now, key);
  side.look();
  assert_eq!(side.engine.stats().failed(), 0);

  side.flush();
  let answer = &side.client.streams[&id];
  assert!(answer.end_stream);
  assert_eq!(answer.data, b"ok");
  assert_eq!(answer.reset_code, None);
  assert!(side.ask(1, "GET", None)[0] > id);
}

/// The answers of a turn free their streams before the engine reads the next requests.
#[test]
fn answers_make_room_for_the_requests_read_behind_them() {
  let mut side = Side::new(&Options::server(), Instant::now(), 65_535, false);
  for id in side.ask(128, "GET", None) {
    side.answer(id, &head(200), b"ok");
  }
  assert_eq!(side.whole, 128);

  let mut wire = Vec::new();
  for n in 128..256 {
    let id = StreamId::new(2 * n + 1).expect("an id");
    wire.extend_from_slice(&raw_headers_frame(id, &minimal_get_block(), true, true));
  }
  side.read(&wire);
  assert_eq!(side.engine.stats().refused(), 0);
  assert_eq!(side.engine.counted_streams, 128);
}

/// A client that reads nothing gets one batch. An urgent answer stands behind no more than that.
#[test]
fn answers_without_a_reader_fill_one_batch() {
  let options = Options::server()
    .with_write_burst(16_384)
    .with_keep_alive(None);
  let mut side = Side::new(&options, Instant::now(), 65_535, false);
  for _ in 0..10 {
    for id in side.ask(10, "GET", None) {
      side.answer(id, &head(200), &[7; 400]);
    }
    side.write(0, true);
  }
  assert!(side.whole > 30 && side.whole < 45, "{}", side.whole);

  let urgent = side.ask(1, "GET", Some("u=0"))[0];
  side.answer(urgent, &head(200), &[7; 400]);
  let batch = side.data_end;
  side.write(1, true);
  side.write(100, true);
  side.write(0, true);
  assert_eq!(
    side.data_end, batch,
    "`DATA` waits for the end of the batch"
  );

  side.write(usize::MAX, true);
  side.write(usize::MAX, true);
  let next = frames(&side.wire[batch as usize..])
    .into_iter()
    .find(|frame| is_data(frame));
  assert_eq!(next.map(kind), Some((urgent, FrameType::Data)));
  side.flush();
  assert!(side.engine.streams.is_empty());
}

#[test]
fn a_more_urgent_stream_goes_first() {
  for (first, second) in [(None, Some("u=1")), (Some("u=1"), None)] {
    let mut side = Side::new(&Options::server(), Instant::now(), 65_535, false);
    let one = side.ask(1, "GET", first)[0];
    let two = side.ask(1, "GET", second)[0];
    let start = side.wire.len();
    side.answer(one, &head(200), &[7; 400]);
    side.answer(two, &head(200), &[7; 400]);
    // Only the urgent one goes past the lists, and the other one as soon as it is alone.
    assert_eq!(side.whole, if first.is_some() { 2 } else { 0 });
    side.flush();

    let order: Vec<_> = frames(&side.wire[start..])
      .into_iter()
      .filter(|frame| is_data(frame))
      .map(|frame| kind(frame).0)
      .collect();
    let want = if first.is_some() {
      [one, two]
    } else {
      [two, one]
    };
    assert_eq!(order, want);
  }
}

/// A body that waits for its turn keeps the small answers beside it in the scheduler's hands.
#[test]
fn small_answers_leave_a_download_its_share() {
  let now = Instant::now();
  let options = Options::server()
    .with_write_burst(16_384)
    .with_keep_alive(None);
  let [one, two] = both(&options, 1 << 20, now, |side| {
    side.read(&raw_window_update(StreamId::ZERO, 1 << 20));
    let download = side.ask(1, "GET", None)[0];
    side.begin(download);
    for _ in 0..10 {
      side.piece(download, 20_000);
      for id in side.ask(4, "GET", None) {
        side.answer(id, &head(200), &[7; 1_000]);
      }
      side.write(usize::MAX, true);
    }
    side.end(download, false);
    side.flush();
    download
  });
  assert_eq!(one.whole, 0);
  assert_eq!(one.wire, two.wire);
}

/// An answer in one step leaves the clocks alone until the next call that looks at them.
#[test]
fn the_clocks_hear_of_an_answer() {
  let t0 = Instant::now();
  let t1 = t0 + Duration::from_millis(300);
  let timeouts = Timeouts::server()
    .with_idle(Some(Duration::from_secs(9)))
    .with_write(Some(Duration::from_secs(7)));
  let options = Options::server().with_timeouts(timeouts);
  let [one, two] = [false, true].map(|step_by_step| {
    let mut side = Side::new(&options, t0, 65_535, step_by_step);
    let id = side.ask(1, "GET", None)[0];
    side.now = t1;
    side.answer(id, &head(200), b"ok");
    side
  });
  let [mut one, mut two] = [one, two];
  assert_eq!(one.whole, 1);
  assert!(one.engine.owes_settle);
  assert!(!one.engine.conn_write.runs() && !one.engine.idle.runs());

  one.engine.settle_now(t1);
  two.engine.fill(t1);
  assert!(!one.engine.owes_settle);
  assert!(one.engine.conn_write.runs() && one.engine.idle.runs());
  assert_eq!(one.engine.conn_write.end(), two.engine.conn_write.end());
  assert_eq!(one.engine.idle.end(), two.engine.idle.end());
  let deadline = one.engine.deadline().expect("a clock runs");
  assert!(deadline <= t1 + Duration::from_secs(7));

  // Nothing is owed any more, so a later call does not move them.
  let before = one.engine.conn_write.end();
  one.engine.settle_now(t1 + Duration::from_secs(1));
  assert_eq!(one.engine.conn_write.end(), before);
}

/// Behind the last answer of a connection that shuts down nothing more is read.
#[test]
fn the_last_answer_closes_a_draining_connection() {
  for len in [0, 5] {
    let [one, two] = both(&Options::server(), 65_535, Instant::now(), |side| {
      let id = side.ask(1, "GET", None)[0];
      side.engine.shutdown(side.now);
      side.look();
      side.flush();
      assert_eq!(side.engine.stage(), Stage::Draining);
      side.answer(id, &head(200), &body_of(id, len));
      if side.whole == 1 {
        assert_eq!(side.engine.stage(), Stage::Closing);
      }
      side.flush();
      assert_eq!(side.engine.stage(), Stage::Closed);
      id
    });
    assert_eq!(one.whole, 1);
    assert_eq!(one.wire, two.wire);
    assert_eq!(one.client.goaways_received.len(), 2);
    assert_eq!(one.client.goaways_received, two.client.goaways_received);
  }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Phase {
  Asked,
  Streaming,
  Done,
}

#[derive(Clone, Debug)]
enum Op {
  Ask(usize, &'static str, Option<&'static str>),
  Answer(usize, u16, usize, Vec<(&'static str, usize)>, bool),
  Begin(usize),
  Piece(usize, usize),
  End(usize, bool),
  Reset(usize),
  Prioritize(usize, &'static str),
  Window(usize, u32),
  ConnectionWindow(u32),
  InitialWindow(u32),
  Table(u32),
  Ping(u8),
  Write(usize, bool),
}

fn len_strategy() -> impl Strategy<Value = usize> {
  prop_oneof![
    4 => 0usize..=1_100,
    2 => 2_040usize..=2_056,
    1 => 16_300usize..=16_400,
    1 => 0usize..=20_000,
  ]
}

/// Fields that come back now and then. Some fill the encoder's table, or have no room in it.
fn fields_strategy() -> impl Strategy<Value = Vec<(&'static str, usize)>> {
  let name = prop::sample::select(vec!["x-a", "x-b", "x-c"]);
  let len = prop::sample::select(vec![10usize, 40, 600, 2_000, 2_500, 3_000, 4_000]);
  vec((name, len), 0..=3)
}

fn table_strategy() -> impl Strategy<Value = u32> {
  prop::sample::select(vec![0u32, 200, 1_000, 4_096, 4_096, 4_096])
}

fn priority_strategy() -> impl Strategy<Value = &'static str> {
  prop_oneof![
    Just("u=0"),
    Just("u=1"),
    Just("u=3, i"),
    Just("u=6"),
    Just("i"),
  ]
}

fn op_strategy() -> impl Strategy<Value = Op> {
  prop_oneof![
    8 => (
      1usize..=4,
      prop_oneof![5 => Just("GET"), 1 => Just("HEAD")],
      prop::option::weighted(0.2, priority_strategy()),
    ).prop_map(|(count, method, priority)| Op::Ask(count, method, priority)),
    16 => (
      any::<usize>(),
      prop_oneof![6 => Just(200u16), 1 => Just(204u16), 1 => Just(304u16), 2 => Just(404u16)],
      len_strategy(),
      fields_strategy(),
      prop::bool::weighted(0.05),
    ).prop_map(|(pick, status, len, more, line)| Op::Answer(pick, status, len, more, line)),
    2 => any::<usize>().prop_map(Op::Begin),
    3 => (any::<usize>(), len_strategy()).prop_map(|(pick, len)| Op::Piece(pick, len)),
    2 => (any::<usize>(), any::<bool>()).prop_map(|(pick, trailers)| Op::End(pick, trailers)),
    1 => any::<usize>().prop_map(Op::Reset),
    1 => (any::<usize>(), priority_strategy()).prop_map(|(pick, line)| Op::Prioritize(pick, line)),
    1 => (any::<usize>(), 1u32..=20_000).prop_map(|(pick, octets)| Op::Window(pick, octets)),
    2 => (1u32..=40_000).prop_map(Op::ConnectionWindow),
    1 => prop_oneof![Just(0u32), 1u32..=2_000, Just(65_535u32)].prop_map(Op::InitialWindow),
    1 => table_strategy().prop_map(Op::Table),
    1 => any::<u8>().prop_map(Op::Ping),
    12 => (
      prop_oneof![4 => Just(usize::MAX), 1 => Just(0usize), 1 => Just(1usize), 2 => 1usize..=20_000],
      prop::bool::weighted(0.85),
    ).prop_map(|(most, passes_on)| Op::Write(most, passes_on)),
  ]
}

/// The `pick`th stream among those in `phase`, or among all.
fn choose(
  streams: &mut [(StreamId, Phase)],
  phase: Option<Phase>,
  pick: usize,
) -> Option<(StreamId, &mut Phase)> {
  let mut fitting: Vec<_> = streams
    .iter_mut()
    .filter(|(_, now)| phase.is_none_or(|phase| *now == phase))
    .collect();
  let at = pick.checked_rem(fitting.len())?;
  let (id, phase) = fitting.swap_remove(at);
  Some((*id, phase))
}

proptest! {
  #![proptest_config(ProptestConfig::with_cases(256))]

  /// The client reads the same answers, whatever else happens beside them. `DATA` may stand
  /// elsewhere and may be cut elsewhere. While both ways have sent the same frames, both engines
  /// are in the same state. Until the first trailers, which may go out at another time, each head
  /// has the same octets: the encoder's table is what it would be if nobody had tried the one step.
  #[test]
  fn one_step_or_four_calls_make_the_same_answers(
    burst in prop_oneof![Just(16_384usize), Just(65_536usize)],
    record in prop_oneof![
      3 => Just(None::<usize>),
      1 => prop_oneof![Just(1_024usize), Just(4_096usize), Just(16_367usize)].prop_map(Some),
    ],
    vectored in any::<bool>(),
    window in prop_oneof![1 => 0u32..=3_000, 3 => Just(65_535u32)],
    table in table_strategy(),
    shutdown_at in prop::option::weighted(0.3, 0usize..80),
    ops in vec(op_strategy(), 1..=80),
  ) {
    let options = Options::server().with_write_burst(burst).with_keep_alive(None);
    let t0 = Instant::now();
    let settings = [
      Setting::new(SETTING_INITIAL_WINDOW_SIZE, window),
      Setting::new(SETTING_HEADER_TABLE_SIZE, table),
    ];
    let mut sides = [false, true].map(|step_by_step| {
      let mut side = Side::with_settings(&options, t0, &settings, step_by_step);
      side.engine.set_record_size(record.and_then(NonZeroUsize::new));
      side.engine.set_vectored(vectored);
      side
    });
    let mut streams: Vec<(StreamId, Phase)> = Vec::new();
    let mut resets = BTreeSet::new();
    let mut is_open = true;

    for (step, op) in ops.into_iter().enumerate() {
      if shutdown_at == Some(step) {
        is_open = false;
        for side in &mut sides {
          side.engine.shutdown(side.now);
          side.look();
        }
      }
      match op {
        Op::Ask(count, method, priority) => {
          if is_open && streams.len() + count <= 100 {
            let [one, two] = sides.each_mut().map(|side| side.ask(count, method, priority));
            prop_assert_eq!(&one, &two);
            streams.extend(one.into_iter().map(|id| (id, Phase::Asked)));
          }
        }
        Op::Answer(pick, status, len, mut more, line) => {
          if let Some((id, phase)) = choose(&mut streams, Some(Phase::Asked), pick) {
            *phase = Phase::Done;
            // Four of the longest heads have room in the core's queue beside all short ones.
            if sides.iter().any(|side| side.waiting.len() >= 4) {
              more.clear();
            }
            let mut head = long_head(status, &more);
            if line {
              head.fields_mut().append("priority", b"u=1").expect("a field");
            }
            for side in &mut sides {
              side.answer(id, &head, &body_of(id, len));
            }
          }
        }
        Op::Begin(pick) => {
          if let Some((id, phase)) = choose(&mut streams, Some(Phase::Asked), pick) {
            *phase = Phase::Streaming;
            for side in &mut sides {
              side.begin(id);
            }
          }
        }
        Op::Piece(pick, len) => {
          if let Some((id, _)) = choose(&mut streams, Some(Phase::Streaming), pick) {
            for side in &mut sides {
              side.piece(id, len);
            }
          }
        }
        Op::End(pick, trailers) => {
          if let Some((id, phase)) = choose(&mut streams, Some(Phase::Streaming), pick) {
            *phase = Phase::Done;
            for side in &mut sides {
              side.end(id, trailers);
            }
          }
        }
        Op::Reset(pick) => {
          if let Some((id, phase)) = choose(&mut streams, None, pick) {
            resets.insert(id);
            for side in &mut sides {
              side.read(&raw_rst_stream(id, H2Error::Cancel));
              if *phase != Phase::Done {
                side.engine.release(side.now, side.keys[&id]);
                side.look();
              }
            }
            *phase = Phase::Done;
          }
        }
        Op::Prioritize(pick, line) => {
          if let Some((id, _)) = choose(&mut streams, None, pick) {
            for side in &mut sides {
              side.read(&raw_priority_update(id, line.as_bytes()));
            }
          }
        }
        Op::Window(pick, octets) => {
          if let Some((id, _)) = choose(&mut streams, None, pick) {
            for side in &mut sides {
              side.read(&raw_window_update(id, octets));
            }
          }
        }
        Op::ConnectionWindow(octets) => {
          for side in &mut sides {
            side.read(&raw_window_update(StreamId::ZERO, octets));
          }
        }
        Op::InitialWindow(octets) => {
          for side in &mut sides {
            side.set_window(octets);
          }
        }
        Op::Table(octets) => {
          for side in &mut sides {
            side.set(Setting::new(SETTING_HEADER_TABLE_SIZE, octets));
          }
        }
        Op::Ping(octet) => {
          for side in &mut sides {
            side.client.send_ping([octet; 8]);
            let ping = side.client.take_tx();
            side.read(&ping);
          }
        }
        Op::Write(most, passes_on) => {
          for side in &mut sides {
            side.write(most, passes_on);
            side.now += Duration::from_millis(1);
          }
          let [one, two] = &sides;
          if one.is_quiet() && two.is_quiet() && one.sorted_frames() == two.sorted_frames() {
            prop_assert_eq!(one.state(), two.state());
          }
        }
      }
    }

    // All windows open, and every answer is given.
    for side in &mut sides {
      side.set_window(1 << 24);
      side.read(&raw_window_update(StreamId::ZERO, 1 << 24));
      for &(id, phase) in &streams {
        match phase {
          Phase::Asked => side.answer(id, &head(200), b"late"),
          Phase::Streaming => side.end(id, true),
          Phase::Done => {}
        }
      }
      side.flush();
    }

    let [one, two] = &sides;
    for (one, two) in one.heads().iter().zip(two.heads()) {
      prop_assert_eq!(one, two);
    }
    for (id, _) in &streams {
      if resets.contains(id) {
        continue;
      }
      let answer = &one.client.streams[id];
      prop_assert!(answer.end_stream, "{:?} has no end", id);
      prop_assert_eq!(answer, &two.client.streams[id]);
    }
    prop_assert_eq!(two.whole, 0);
    for side in &sides {
      prop_assert_eq!(side.engine.stage(), if is_open { Stage::Open } else { Stage::Closed });
      prop_assert!(side.engine.streams.is_empty());
      prop_assert!(side.engine.scheduler.is_empty() && side.engine.owing.is_empty());
      prop_assert_eq!(side.engine.counted_streams, 0);
      prop_assert_eq!(side.engine.stats().refused(), 0);
      prop_assert_eq!(side.engine.stats().opened(), streams.len() as u64);
    }
    prop_assert_eq!(&one.client.goaways_received, &two.client.goaways_received);
  }
}
