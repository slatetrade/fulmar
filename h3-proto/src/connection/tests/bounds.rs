//! What happens at the bounds of [`Limits`] when they are reached.

use super::{
  heads::{Got, our_decoder, owned, peer_encoder, read, sent, started},
  *,
};

/// The code that these tests give streams up with.
const CODE: u64 = H3Error::RequestCancelled.code();

/// Request stream number `n`.
const fn at(n: u64) -> StreamId {
  StreamId::new(4 * n)
}

/// Both aborts of stream `id`.
fn aborts(id: StreamId, error: H3Error) -> [(StreamKind, Vec<u8>); 2] {
  let code = error.code();
  [
    (StreamKind::ResetStream { id, code }, Vec::new()),
    (StreamKind::StopSending { id, code }, Vec::new()),
  ]
}

// ── requests ─────────────────────────────────────────────────────────────────────────

/// A server that takes so many requests at once.
fn serving(streams: u32) -> Connection<Server, General> {
  started(Limits::new().with_max_streams(streams), &[])
}

fn provide<Ro: Role>(c: &mut Connection<Ro, General>, n: u64) -> Provided {
  c.provide_stream(StreamRole::Request, at(n))
}

/// The server takes request `n`, and has read its head.
fn take(s: &mut Connection<Server, General>, n: u64) {
  let request = request_headers_frame(&GET_REQUEST);
  assert_eq!(provide(s, n), Provided::Registered);
  assert_eq!(
    read(s, at(n), &request).map(|(got, taken)| (got.len(), taken)),
    Ok((1, request.len()))
  );
}

#[test]
fn a_request_without_a_slot_is_turned_away() {
  let mut s = serving(2);
  take(&mut s, 0);
  take(&mut s, 1);
  assert_eq!(provide(&mut s, 2), Provided::Rejected);
  assert_eq!(sent(&mut s), aborts(at(2), H3Error::RequestRejected));
  // What still comes on it is taken, and is nothing.
  let request = request_headers_frame(&GET_REQUEST);
  assert_eq!(
    read(&mut s, at(2), &request),
    Ok((Vec::new(), request.len()))
  );
  assert_eq!(s.handle_stream_fin(at(2)), Err(Error::Closed));
  // The two that are here stay, and are known.
  assert_eq!(provide(&mut s, 0), Provided::Registered);
  assert_eq!(s.send_response(at(0), &RESPONSE[..], true), Ok(()));
  assert_eq!(s.send_response(at(1), &RESPONSE[..], true), Ok(()));
  assert_eq!((s.poll_event(), s.is_failed()), (None, false));
  // With a table the peer's encoder has to know that nobody reads the head (RFC 9204
  // §2.2.2.2): a Stream Cancellation.
  let limits = Limits::new().with_max_streams(1).with_qpack(4096, 0, 0);
  let mut s = started::<Server>(limits, &[]);
  assert_eq!(provide(&mut s, 0), Provided::Registered);
  assert_eq!(provide(&mut s, 1), Provided::Rejected);
  let mut out = aborts(at(1), H3Error::RequestRejected).to_vec();
  let decoder = StreamKind::Existing(our_decoder::<Server>());
  out.push((decoder, std::vec![0x44]));
  assert_eq!(sent(&mut s), out);
}

#[test]
fn every_end_of_a_request_gives_its_place_back() {
  type End = fn(&mut Connection<Server, General>);
  let ends: [(&str, End); 7] = [
    ("both FINs", |s| {
      assert_eq!(s.handle_stream_fin(at(0)), Ok(()));
      assert_eq!(s.send_response(at(0), &RESPONSE[..], true), Ok(()));
      assert_eq!(s.finish(at(0)), Ok(()));
    }),
    ("both FINs, and the answer first", |s| {
      assert_eq!(s.send_response(at(0), &RESPONSE[..], true), Ok(()));
      assert_eq!(s.finish(at(0)), Ok(()));
      assert_eq!(s.handle_stream_fin(at(0)), Ok(()));
    }),
    ("a reset by us", |s| s.reset_stream(at(0), CODE)),
    ("a reset by the peer", |s| {
      s.handle_stream_reset(at(0), CODE)
    }),
    ("each half is stopped", |s| {
      s.stop_receiving(at(0), CODE);
      s.handle_stop_sending(at(0));
    }),
    ("what follows is malformed", |s| {
      let trailers = request_headers_frame(&RESPONSE);
      assert_eq!(
        read(s, at(0), &trailers),
        Err(Error::Protocol(H3Error::MessageError))
      );
    }),
    ("what follows is malformed, and nobody reads it", |s| {
      let trailers = request_headers_frame(&RESPONSE);
      drop(s.handle_stream(at(0), &trailers, &mut [0; 64]));
    }),
  ];
  for (end, run) in ends {
    let mut s = serving(1);
    take(&mut s, 0);
    run(&mut s);
    drain_transmits(&mut s);
    assert_eq!(provide(&mut s, 1), Provided::Registered, "{end}");
    assert_eq!(provide(&mut s, 2), Provided::Rejected, "{end}: one place");
    assert!(!s.is_failed(), "{end}");
  }
  // Our abort that answers the peer's holds the place until it is out.
  let mut s = serving(1);
  take(&mut s, 0);
  s.handle_stream_reset(at(0), CODE);
  assert_eq!(provide(&mut s, 1), Provided::Rejected);
  drain_transmits(&mut s);
  assert_eq!(provide(&mut s, 2), Provided::Registered);
}

#[test]
fn a_flood_of_requests_fails_nobody() {
  let flood = if cfg!(miri) { 50 } else { 10_000 };
  let mut s = serving(1);
  take(&mut s, 0);
  for n in 1..=flood {
    assert_eq!(provide(&mut s, n), Provided::Rejected);
  }
  assert!(!s.is_failed());
  // There are places for four aborts, and the driver ends the other streams by itself.
  let rejected: Vec<_> = (1..=4)
    .flat_map(|n| aborts(at(n), H3Error::RequestRejected))
    .collect();
  assert_eq!(sent(&mut s), rejected);
  // The abort of a request that was taken goes in front of them.
  for n in 1..=4 {
    assert_eq!(provide(&mut s, flood + n), Provided::Rejected);
  }
  s.reset_stream(at(0), CODE);
  assert_eq!(
    s.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: at(0),
      code: CODE
    })
  );
  assert!(!s.is_failed());
}

/// A head that nobody asks for.
struct Unasked;

impl Headers for Unasked {
  fn for_each(&self, _: &mut dyn FnMut(crate::headers::HeaderField<'_>)) -> Result<(), Error> {
    panic!("the head is not looked at");
  }
}

#[test]
fn a_client_opens_no_more_than_its_limit() {
  let mut c = started::<Client>(Limits::new().with_max_streams(2), &[]);
  for n in 0..2 {
    assert_eq!(c.open_request(at(n), &GET_REQUEST[..]), Ok(()));
  }
  assert_eq!(drain_transmits(&mut c), 2);
  let mut out = b"what the driver has".to_vec();
  assert_eq!(c.open_request(at(2), &Unasked), Err(Error::TooManyStreams));
  assert_eq!(
    c.open_request_into(at(2), &Unasked, &mut out),
    Err(Error::TooManyStreams)
  );
  assert_eq!(out, b"what the driver has");
  assert_eq!(sent(&mut c), Vec::new());
  // What can never be opened is told first.
  let never = Err(Error::Protocol(H3Error::StreamCreation));
  assert_eq!(c.open_request(StreamId::new(1), &Unasked), never);
  assert_eq!(c.open_request(at(1), &Unasked), never);
  // One request is over, and the stream that found no place is as good as before.
  assert_eq!(c.finish(at(0)), Ok(()));
  assert!(read(&mut c, at(0), &request_headers_frame(&RESPONSE)).is_ok());
  assert_eq!(c.handle_stream_fin(at(0)), Ok(()));
  assert_eq!(c.open_request(at(2), &GET_REQUEST[..]), Ok(()));
  assert_eq!(
    c.open_request(at(3), &GET_REQUEST[..]),
    Err(Error::TooManyStreams)
  );
  drain_transmits(&mut c);
  // A stream that the driver gives is turned away too, with the code that a client may use
  // (RFC 9114 §4.1.1).
  assert_eq!(provide(&mut c, 4), Provided::Rejected);
  assert_eq!(sent(&mut c), aborts(at(4), H3Error::RequestCancelled));
  assert!(!c.is_failed());
}

// ── pushes ───────────────────────────────────────────────────────────────────────────

const TOO_MANY: Error = Error::Protocol(H3Error::ExcessiveLoad);

fn pushing<Ro: Role>(pushes: usize) -> Connection<Ro, General> {
  started(Limits::new().with_max_pushes(pushes), &[])
}

/// Stream number `n` of those that a server opens for its pushes.
const fn push_stream(n: u64) -> StreamId {
  StreamId::new(15 + 4 * n)
}

/// The first octets of the stream of push `id`, with the head of its answer.
fn pushed(id: u64) -> Vec<u8> {
  let mut number = [0; 8];
  let n = varint::encode(id, &mut number).expect("a push ID");
  let mut octets = std::vec![0x01];
  octets.extend_from_slice(&number[..n]);
  octets.extend_from_slice(&request_headers_frame(PUSH_RESPONSE_200));
  octets
}

/// The server's CANCEL_PUSH for push `id`.
fn server_cancels(c: &mut Connection<Client, General>, id: u64) -> Result<(), H3Error> {
  let mut octets = [0; 16];
  let n = frame::encode_cancel_push(id, &mut octets).expect("a frame");
  feed_control(c, &octets[..n])
}

fn events<Ro: Role>(c: &mut Connection<Ro, General>) -> Vec<Event> {
  core::iter::from_fn(|| c.poll_event()).collect()
}

#[test]
fn there_is_no_push_without_a_number_for_it() {
  let mut c = pushing::<Client>(0);
  for id in [0, 3] {
    assert_eq!(c.set_max_push_id(id), Err(TOO_MANY));
  }
  assert_eq!(c.local_max_push_id(), None);
  assert_eq!(sent(&mut c), Vec::new());
  // So a server may not push.
  assert_eq!(
    read(&mut c, push_stream(0), &pushed(0)),
    Err(Error::Protocol(H3Error::IdError))
  );
  // A server whose client would take pushes promises none.
  let mut s = pushing::<Server>(0);
  take(&mut s, 0);
  assert_eq!(feed_control(&mut s, &[0x0d, 0x01, 0x05]), Ok(()));
  assert_eq!(events(&mut s), [Event::MaxPushId(5)]);
  assert_eq!(
    s.send_push_promise(at(0), 0, PUSH_PROMISE_GET),
    Err(TOO_MANY)
  );
  assert_eq!(sent(&mut s), Vec::new());
  assert!(!s.is_failed());
}

#[test]
fn a_client_allows_as_many_pushes_as_it_has_places() {
  let mut c = pushing::<Client>(2);
  assert_eq!(c.set_max_push_id(2), Err(TOO_MANY));
  assert_eq!(c.set_max_push_id(1), Ok(()));
  assert_eq!(c.set_max_push_id(2), Err(TOO_MANY));
  drain_transmits(&mut c);
  assert!(read(&mut c, push_stream(0), &pushed(0)).is_ok());
  assert_eq!(events(&mut c), [Event::PushStream(push_stream(0))]);
  assert_eq!(c.set_max_push_id(2), Err(TOO_MANY), "it still comes");
  assert_eq!(c.handle_stream_fin(push_stream(0)), Ok(()));
  assert_eq!(c.set_max_push_id(2), Ok(()));
  assert_eq!(c.set_max_push_id(3), Err(TOO_MANY));
}

#[test]
fn a_server_promises_as_many_pushes_as_it_has_places() {
  let limits = Limits::new().with_max_pushes(2).with_max_streams(2);
  let mut s = started::<Server>(limits, &[]);
  take(&mut s, 0);
  assert_eq!(feed_control(&mut s, &[0x0d, 0x01, 0x0a]), Ok(()));
  let promise = |s: &mut Connection<Server, General>, id| {
    let waiting = s.tx.has_capacity(queue::TX_N);
    let answer = s.send_push_promise(at(0), id, PUSH_PROMISE_GET);
    assert!(
      answer.is_ok() || s.tx.has_capacity(queue::TX_N) == waiting,
      "what is refused is not queued"
    );
    answer
  };
  for id in 0..2 {
    assert_eq!(promise(&mut s, id), Ok(()));
    assert_eq!(s.open_push_stream(push_stream(id), id), Ok(()));
  }
  assert_eq!(promise(&mut s, 2), Err(TOO_MANY));
  drain_transmits(&mut s);
  assert_eq!(promise(&mut s, 2), Err(TOO_MANY));
  // Pushes take no place of a request.
  assert_eq!(provide(&mut s, 1), Provided::Registered);
  assert_eq!(provide(&mut s, 2), Provided::Rejected);
  drain_transmits(&mut s);
  let answer = s.send_response(push_stream(0), PUSH_RESPONSE_200, true);
  assert_eq!(answer, Ok(()));
  assert_eq!(s.finish(push_stream(0)), Ok(()));
  assert_eq!(promise(&mut s, 2), Err(TOO_MANY), "its end is not out");
  drain_transmits(&mut s);
  assert_eq!(promise(&mut s, 2), Ok(()));
  assert_eq!(promise(&mut s, 3), Err(TOO_MANY));
  assert!(!s.is_failed());
}

#[test]
fn a_flood_of_late_push_streams_fails_nobody() {
  let mut c = pushing::<Client>(1);
  // Every other push is cancelled before its stream comes, so that the client remembers
  // each by itself, and at last forgets the first.
  for id in 0..12 {
    assert_eq!(c.set_max_push_id(id), Ok(()));
    drain_transmits(&mut c);
    if id % 2 == 0 {
      assert_eq!(server_cancels(&mut c, id), Ok(()));
      assert_eq!(events(&mut c), [Event::CancelPush(id)]);
    } else {
      let stream = push_stream(id);
      assert!(read(&mut c, stream, &pushed(id)).is_ok());
      assert_eq!(c.handle_stream_fin(stream), Ok(()));
      assert_eq!(events(&mut c), [Event::PushStream(stream)]);
    }
  }
  // One push is under way.
  assert_eq!(c.set_max_push_id(12), Ok(()));
  drain_transmits(&mut c);
  let live = push_stream(12);
  assert!(read(&mut c, live, &pushed(12)).is_ok());
  assert_eq!(events(&mut c), [Event::PushStream(live)]);
  // A server can open any number of streams for a push that the client has forgotten.
  let flood = if cfg!(miri) { 50 } else { 1_000 };
  for n in 0..flood {
    let late = push_stream(100 + n);
    let octets = pushed(0);
    assert_eq!(
      read(&mut c, late, &octets),
      Ok((Vec::new(), octets.len())),
      "it is absorbed"
    );
  }
  // One of them is told to stop, and there is room for the push that is given up now.
  assert_eq!(c.cancel_push(12), Ok(()));
  let code = H3Error::RequestCancelled.code();
  assert_eq!(
    sent(&mut c),
    [push_stream(100), live].map(|id| (StreamKind::StopSending { id, code }, Vec::new()))
  );
  assert!(!c.is_failed());
}

mod pushes {
  use super::*;
  use proptest::prelude::*;
  use std::collections::BTreeMap;

  /// One thing that happens to the pushes of a client. The number picks a push.
  #[derive(Debug, Clone, Copy)]
  enum Step {
    /// The client allows one more.
    Allow,
    Promise(u8),
    /// The stream of a push comes, if it has not come yet.
    Open(u8),
    /// A stream that has come ends.
    End(u8),
    ServerCancels(u8),
    ClientCancels(u8),
    Events,
    Transmits,
  }

  fn step() -> impl Strategy<Value = Step> {
    prop_oneof![
      4 => Just(Step::Allow),
      2 => any::<u8>().prop_map(Step::Promise),
      5 => any::<u8>().prop_map(Step::Open),
      3 => any::<u8>().prop_map(Step::End),
      3 => any::<u8>().prop_map(Step::ServerCancels),
      3 => any::<u8>().prop_map(Step::ClientCancels),
      1 => Just(Step::Events),
      2 => Just(Step::Transmits),
    ]
  }

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 2 } else { 256 }))]

    /// Whatever an honest server does, and however late the driver looks, what a client
    /// keeps of pushes has its bound, and nothing of it fails the connection.
    #[test]
    fn what_a_client_keeps_of_pushes_is_bounded(
      places in 1usize..=3,
      steps in proptest::collection::vec(step(), 1..=(if cfg!(miri) { 20 } else { 120 })),
    ) {
      let mut c = pushing::<Client>(places);
      c.open_request(at(0), &GET_REQUEST[..]).expect("a request");
      drain_transmits(&mut c);
      // What the server knows: how many pushes it may make, and the streams of those that
      // it has made, until they end.
      let mut allowed = 0u64;
      let mut streams: BTreeMap<u64, Option<StreamId>> = BTreeMap::new();
      for step in steps {
        // One of the last pushes, which may be over.
        let pick = |n: u8| {
          let last = allowed.checked_sub(1)?;
          let first = last.saturating_sub(4 * places as u64);
          Some(first + u64::from(n) % (last - first + 1))
        };
        match step {
          Step::Allow => {
            let _ = c.set_max_push_id(c.local_max_push_id().map_or(0, |id| id + 1));
          }
          Step::Promise(n) => {
            if let Some(id) = pick(n) {
              let promise = push_promise_frame(id, PUSH_PROMISE_GET);
              prop_assert!(read(&mut c, at(0), &promise).is_ok());
            }
          }
          Step::Open(n) => {
            if let Some(id) = pick(n).filter(|id| !streams.contains_key(id)) {
              let stream = push_stream(id);
              streams.insert(id, Some(stream));
              prop_assert!(read(&mut c, stream, &pushed(id)).is_ok());
            }
          }
          Step::End(n) => {
            let stream = pick(n).and_then(|id| streams.get_mut(&id));
            if let Some(stream) = stream.and_then(Option::take) {
              c.handle_stream_reset(stream, CODE);
            }
          }
          Step::ServerCancels(n) => {
            if let Some(id) = pick(n) {
              prop_assert_eq!(server_cancels(&mut c, id), Ok(()));
            }
          }
          Step::ClientCancels(n) => {
            if let Some(id) = pick(n) {
              let _ = c.cancel_push(id);
            }
          }
          Step::Events => {
            events(&mut c);
          }
          Step::Transmits => {
            drain_transmits(&mut c);
            allowed = c.local_max_push_id().map_or(0, |id| id + 1);
          }
        }
        prop_assert!(!c.is_failed());
        let held = c.push_ref().map_or([0; 8], crate::push::PushTracker::held);
        let most = [3, 2, 4, 4, 4, 4, 1, 1].map(|each| each * places);
        prop_assert!(
          held.iter().zip(most).all(|(held, most)| *held <= most),
          "{:?} of {:?}",
          held,
          most
        );
      }
    }
  }
}

// ── heads that are held ──────────────────────────────────────────────────────────────

/// Octets of the header of each frame here.
const HEADER: usize = 2;

fn waits_no_more(n: u64) -> Event {
  Event::StreamUnblocked(at(n))
}

/// A server with so many buffers for heads, which has taken requests `0..streams`.
fn holding(heads: usize, streams: u64) -> Connection<Server, General> {
  let mut s = started::<Server>(Limits::new().with_max_held_heads(heads), &[]);
  for n in 0..streams {
    assert_eq!(provide(&mut s, n), Provided::Registered);
  }
  s
}

/// The head of a request, and where a first piece of it ends that needs a buffer.
fn head() -> (Vec<u8>, usize) {
  (request_headers_frame(&GET_REQUEST), HEADER + 3)
}

/// The requests that wait for a buffer, in their order, and how many buffers are away.
/// Requests `0..32` and the pushes of these tests have to agree with it.
fn line<Ro: Role>(c: &mut Connection<Ro, General>) -> (Vec<StreamId>, u32) {
  let ids: Vec<_> = (0..32).flat_map(|n| [at(n), push_stream(n)]).collect();
  c.streams.line(&ids)
}

/// Gives `octets` to request `n`, all of which it takes. What came out.
fn give<Ro: Role>(c: &mut Connection<Ro, General>, n: u64, octets: &[u8]) -> Vec<Got> {
  let (got, taken) = read(c, at(n), octets).expect("good octets");
  assert_eq!(taken, octets.len());
  got
}

/// Gives `octets` to stream `id`, of which it takes the header of a frame alone: the rest
/// waits for a buffer.
fn give_in_vain<Ro: Role>(c: &mut Connection<Ro, General>, id: StreamId, octets: &[u8]) {
  assert_eq!(read(c, id, octets), Ok((Vec::new(), HEADER)));
  assert!(c.is_stream_blocked(id));
}

#[test]
fn a_head_that_finds_no_buffer_is_told_so() {
  let mut s = holding(1, 2);
  let (head, cut) = head();
  let whole = [Got::Request(owned(&GET_REQUEST))];
  assert_eq!(give(&mut s, 0, &head[..cut]), []);
  give_in_vain(&mut s, at(1), &head[..cut]);
  assert!(!s.is_stream_blocked(at(0)));
  // Until it is its turn the stream takes nothing, and no event comes.
  for octets in [&head[HEADER..], b""] {
    assert_eq!(read(&mut s, at(1), octets), Err(Error::Blocked));
  }
  assert_eq!(s.handle_stream_fin(at(1)), Err(Error::Blocked));
  assert_eq!((events(&mut s), sent(&mut s)), (Vec::new(), Vec::new()));
  // The other head has been read, and the event is what gives the buffer on.
  assert_eq!(give(&mut s, 0, &head[cut..]), whole);
  assert!(s.is_stream_blocked(at(1)));
  assert_eq!(events(&mut s), [waits_no_more(1)]);
  assert!(!s.is_stream_blocked(at(1)));
  // The end of the stream comes behind the octets that the driver has kept.
  assert_eq!(s.handle_stream_fin(at(1)), Err(Error::Blocked));
  let (last, others) = head[HEADER..].split_last().expect("a section");
  for octet in others {
    assert_eq!(give(&mut s, 1, &[*octet]), []);
  }
  assert_eq!(give(&mut s, 1, &[*last]), whole);
  assert_eq!(s.handle_stream_fin(at(1)), Ok(()));
  assert_eq!(
    (events(&mut s), line(&mut s)),
    (Vec::new(), (Vec::new(), 0))
  );
  assert!(!s.is_failed());
}

#[test]
fn buffers_go_round_in_turn() {
  let mut s = holding(2, 8);
  let (head, cut) = head();
  for n in 0..2 {
    assert_eq!(give(&mut s, n, &head[..cut]), []);
  }
  for n in 2..6 {
    give_in_vain(&mut s, at(n), &head[..cut]);
  }
  assert_eq!(line(&mut s), (std::vec![at(2), at(3), at(4), at(5)], 2));
  // A buffer that comes back is for the first of them, and not for who comes now.
  assert_eq!(give(&mut s, 1, &head[cut..]).len(), 1);
  give_in_vain(&mut s, at(6), &head[..cut]);
  assert_eq!(events(&mut s), [waits_no_more(2)]);
  // Who goes leaves the others in their order: the last, the first, and one between.
  s.reset_stream(at(6), CODE);
  s.reset_stream(at(3), CODE);
  s.reset_stream(at(5), CODE);
  drain_transmits(&mut s);
  give_in_vain(&mut s, at(7), &head[..cut]);
  assert_eq!(line(&mut s), (std::vec![at(4), at(7)], 2));
  assert_eq!(give(&mut s, 0, &head[cut..]).len(), 1);
  assert_eq!(give(&mut s, 2, &head[HEADER..]).len(), 1);
  assert_eq!(events(&mut s), [waits_no_more(4), waits_no_more(7)]);
  assert_eq!(line(&mut s), (Vec::new(), 2));
  for n in [7, 4] {
    assert_eq!(give(&mut s, n, &head[HEADER..]).len(), 1);
  }
  assert_eq!(line(&mut s), (Vec::new(), 0));
}

#[test]
fn a_whole_head_needs_no_buffer() {
  let mut s = holding(1, 4);
  let (head, cut) = head();
  assert_eq!(give(&mut s, 0, &head[..cut]), []);
  give_in_vain(&mut s, at(1), &head[..cut]);
  // It passes those that wait.
  assert_eq!(give(&mut s, 2, &head).len(), 1);
  assert_eq!(line(&mut s), (std::vec![at(1)], 1));
  // One that is set aside comes back when the section lies in the input whole.
  s.reset_stream(at(0), CODE);
  assert_eq!(events(&mut s), [waits_no_more(1)]);
  give_in_vain(&mut s, at(3), &head[..cut]);
  assert_eq!(give(&mut s, 1, &head[HEADER..]).len(), 1);
  assert_eq!(events(&mut s), [waits_no_more(3)]);
}

#[test]
fn a_header_alone_takes_none() {
  let mut s = holding(1, 2);
  let (head, cut) = head();
  for n in 1..=HEADER {
    assert_eq!(give(&mut s, 0, &head[n - 1..n]), []);
  }
  assert_eq!(line(&mut s), (Vec::new(), 0));
  assert_eq!(give(&mut s, 1, &head[..cut]), []);
  assert_eq!(line(&mut s), (Vec::new(), 1));
  // Now the first one waits, with no octet of its section here yet.
  assert_eq!(read(&mut s, at(0), &head[HEADER..cut]), Ok((Vec::new(), 0)));
  assert!(s.is_stream_blocked(at(0)));
}

/// The head of a request that refers to entry `n` of the dynamic table, and to nothing else
/// of it.
fn head_with_entry(n: u8) -> Vec<u8> {
  headers_frame_from_qpack(&[n + 2, 0x00, 0xd1, 0xd7, 0xc1, 0x50, 0x01, b'a', 0x80])
}

/// The peer's encoder puts one entry into the table.
fn insert(s: &mut Connection<Server, General>) {
  let mut octets = Vec::new();
  qpack::push_insert_literal(&mut octets, b"x-entry", b"1").expect("an insert");
  assert_eq!(
    read(s, peer_encoder::<Server>(), &octets),
    Ok((Vec::new(), octets.len()))
  );
}

#[test]
fn blocked_streams_leave_a_buffer() {
  // Three streams may wait for the table, so there are four buffers, whatever is asked for.
  let limits = Limits::new().with_qpack(4096, 3, 0).with_max_held_heads(1);
  assert_eq!(limits.max_held_heads(), 4);
  let mut s = started::<Server>(limits, &[]);
  let (head, cut) = head();
  let waiting = head_with_entry(0);
  for n in 0..8 {
    assert_eq!(provide(&mut s, n), Provided::Registered);
  }
  for n in 0..3 {
    assert_eq!(give(&mut s, n, &waiting), []);
    assert!(s.is_stream_blocked(at(n)));
  }
  assert_eq!(s.qpack_blocked_streams(), 3);
  // The fourth is for heads that come in pieces, one after the other.
  assert_eq!(give(&mut s, 3, &head[..cut]), []);
  give_in_vain(&mut s, at(4), &head[..cut]);
  assert_eq!(give(&mut s, 3, &head[cut..]).len(), 1);
  assert_eq!(events(&mut s), [waits_no_more(4)]);
  assert_eq!(give(&mut s, 4, &head[HEADER..]).len(), 1);
  // The insert lets the three go on, and each gives its buffer back.
  insert(&mut s);
  assert_eq!(events(&mut s), [0, 1, 2].map(waits_no_more));
  for n in 0..3 {
    assert_eq!(give(&mut s, n, b"").len(), 1);
  }
  assert_eq!(line(&mut s), (Vec::new(), 0));
}

#[test]
fn a_head_can_wait_for_both() {
  let limits = Limits::new().with_qpack(4096, 1, 0).with_max_held_heads(2);
  for inserted in [false, true] {
    let mut s = started::<Server>(limits, &[]);
    let (head, cut) = head();
    let waiting = head_with_entry(0);
    for n in 0..3 {
      assert_eq!(provide(&mut s, n), Provided::Registered);
    }
    for n in 0..2 {
      assert_eq!(give(&mut s, n, &head[..cut]), []);
    }
    // A whole section has to wait for the table, and there is no buffer for it. So it does
    // not wait there: nothing of it is taken.
    let mut octets = waiting.clone();
    octets.extend_from_slice(&data_frame(b"body"));
    give_in_vain(&mut s, at(2), &octets);
    assert_eq!((s.qpack_blocked_streams(), line(&mut s).1), (0, 2));
    assert_eq!(give(&mut s, 0, &head[cut..]).len(), 1);
    if inserted {
      insert(&mut s);
    }
    assert_eq!(events(&mut s), [waits_no_more(2)]);
    let rest = &octets[HEADER..];
    if inserted {
      let got = give(&mut s, 2, rest);
      assert!(matches!(got.as_slice(), [Got::Request(_), Got::Data(_)]));
      assert_eq!(line(&mut s).1, 1);
      continue;
    }
    // Now it waits for the table, with a buffer.
    let section = waiting.len() - HEADER;
    assert_eq!(read(&mut s, at(2), rest), Ok((Vec::new(), section)));
    assert_eq!((s.qpack_blocked_streams(), line(&mut s).1), (1, 2));
    assert!(s.is_stream_blocked(at(2)));
    insert(&mut s);
    assert_eq!(events(&mut s), [waits_no_more(2)]);
    let got = give(&mut s, 2, &rest[section..]);
    assert!(matches!(got.as_slice(), [Got::Request(_), Got::Data(_)]));
    assert_eq!(line(&mut s).1, 1);
  }
}

/// How far a stream has come when it goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum At {
  /// It holds a buffer.
  Holds,
  /// It waits for one, in front of two others.
  Waits,
  /// One is set aside for it, and the driver has not come back yet.
  HasOne,
}

const ANYWHERE: &[At] = &[At::Holds, At::Waits, At::HasOne];
/// Where a stream is not blocked, so that it takes octets.
const UNBLOCKED: &[At] = &[At::Holds, At::HasOne];

/// A way in which a stream ends, or the reading of it: from where, and what happens then,
/// with the octets that the driver has still to give.
type Way<Ro> = (
  &'static str,
  &'static [At],
  fn(&mut Connection<Ro, General>, StreamId, &[u8]),
);

/// Every one of `ways` on stream `id` of a connection that has one buffer, when the stream
/// has come so far with the section `octets`. Requests 1, 3 and 5 get `head` meanwhile, and
/// after it all there is a buffer for request 7.
fn nothing_is_lost<Ro: Role>(
  make: impl Fn() -> Connection<Ro, General>,
  id: StreamId,
  octets: &[u8],
  head: &[u8],
  ways: &[Way<Ro>],
) {
  let cut = HEADER + 1;
  for (way, starts, out) in ways {
    for start in *starts {
      let case = std::format!("{way}, {start:?}");
      let mut c = make();
      let taken = if *start == At::Holds {
        assert_eq!(read(&mut c, id, &octets[..cut]), Ok((Vec::new(), cut)));
        cut
      } else {
        assert_eq!(give(&mut c, 1, &head[..cut]), []);
        give_in_vain(&mut c, id, &octets[..cut]);
        give_in_vain(&mut c, at(3), &head[..cut]);
        give_in_vain(&mut c, at(5), &head[..cut]);
        HEADER
      };
      if *start == At::HasOne {
        assert_eq!(give(&mut c, 1, &head[cut..]).len(), 1);
        assert_eq!(events(&mut c), [Event::StreamUnblocked(id)], "{case}");
      }
      out(&mut c, id, &octets[taken..]);
      assert!(!c.is_failed(), "{case}");
      drain_transmits(&mut c);
      line(&mut c);
      for n in [1, 3, 5] {
        c.reset_stream(at(n), CODE);
        drain_transmits(&mut c);
      }
      assert_eq!(line(&mut c), (Vec::new(), 0), "{case}");
      let late = events(&mut c)
        .into_iter()
        .find(|event| matches!(event, Event::StreamUnblocked(_)));
      assert_eq!(late, None, "{case}");
      assert_eq!(give(&mut c, 7, &head[..cut]), [], "{case}");
      assert_eq!(line(&mut c), (Vec::new(), 1), "{case}");
    }
  }
}

fn reset_by_us<Ro: Role>(c: &mut Connection<Ro, General>, id: StreamId, _: &[u8]) {
  c.reset_stream(id, CODE);
}

fn reset_by_the_peer<Ro: Role>(c: &mut Connection<Ro, General>, id: StreamId, _: &[u8]) {
  c.handle_stream_reset(id, CODE);
}

fn stopped<Ro: Role>(c: &mut Connection<Ro, General>, id: StreamId, _: &[u8]) {
  c.stop_receiving(id, CODE);
}

fn read_well<Ro: Role>(c: &mut Connection<Ro, General>, id: StreamId, rest: &[u8]) {
  assert_eq!(
    read(c, id, rest).map(|(got, taken)| (got.len(), taken)),
    Ok((1, rest.len()))
  );
}

fn dropped<Ro: Role>(c: &mut Connection<Ro, General>, id: StreamId, rest: &[u8]) {
  drop(c.handle_stream(id, rest, &mut [0; 256]));
}

#[test]
fn every_way_out_gives_the_buffer_back() {
  let (head, _) = head();
  let server = || holding(1, 8);
  nothing_is_lost(
    server,
    at(0),
    &head,
    &head,
    &[
      ("reset by us", ANYWHERE, reset_by_us),
      ("reset by the peer", ANYWHERE, reset_by_the_peer),
      ("stopped", ANYWHERE, stopped),
      ("read", UNBLOCKED, read_well),
      ("dropped", UNBLOCKED, dropped),
    ],
  );
  // A head that is malformed, and one that has too many lines.
  let mut fields = GET_REQUEST.to_vec();
  fields.push((":status", "200"));
  let malformed = request_headers_frame(&fields);
  nothing_is_lost(
    server,
    at(0),
    &malformed,
    &head,
    &[
      ("malformed", UNBLOCKED, |s, id, rest| {
        assert_eq!(
          read(s, id, rest),
          Err(Error::Protocol(H3Error::MessageError))
        );
      }),
      ("malformed and dropped", UNBLOCKED, dropped),
    ],
  );
  let long = headers_frame_from_qpack(&[&[0, 0][..], &[0xd1; 17]].concat());
  nothing_is_lost(
    || {
      let limits = Limits::new()
        .with_max_held_heads(1)
        .with_max_field_section(1_024, 16);
      let mut s = started::<Server>(limits, &[]);
      for n in 0..8 {
        assert_eq!(provide(&mut s, n), Provided::Registered);
      }
      s
    },
    at(0),
    &long,
    &head,
    &[
      ("too large", UNBLOCKED, |s, id, rest| {
        assert_eq!(
          read(s, id, rest),
          Ok((std::vec![Got::TooLarge], rest.len()))
        );
      }),
      ("too large and dropped", UNBLOCKED, dropped),
    ],
  );
  // Trailers, on a stream that the server has still to answer.
  let trailers = request_headers_frame(&TRAILERS);
  nothing_is_lost(
    || {
      let mut s = server();
      assert_eq!(give(&mut s, 0, &head).len(), 1);
      s
    },
    at(0),
    &trailers,
    &head,
    &[
      ("reset by us", ANYWHERE, reset_by_us),
      ("reset by the peer", ANYWHERE, reset_by_the_peer),
      (
        "reset by a peer that wants its answer",
        ANYWHERE,
        |s, id, _| {
          s.handle_stream_reset(id, H3Error::NoError.code());
          assert_eq!(s.send_response(id, &RESPONSE[..], true), Ok(()));
        },
      ),
      ("stopped", ANYWHERE, stopped),
      ("read", UNBLOCKED, |s, id, rest| {
        read_well(s, id, rest);
        assert_eq!(s.handle_stream_fin(id), Ok(()));
      }),
      ("dropped", UNBLOCKED, dropped),
    ],
  );
}

/// A client that has eight requests out, one buffer, and allows a push.
fn asking() -> Connection<Client, General> {
  let limits = Limits::new().with_max_held_heads(1).with_max_pushes(1);
  let mut c = started::<Client>(limits, &[]);
  c.set_max_push_id(0).expect("a push");
  drain_transmits(&mut c);
  for n in 0..8 {
    c.open_request(at(n), &GET_REQUEST[..]).expect("a request");
    drain_transmits(&mut c);
  }
  c
}

/// The same, and the stream of the push has come.
fn asking_with_a_push() -> Connection<Client, General> {
  let mut c = asking();
  let id = push_stream(0);
  assert_eq!(read(&mut c, id, &[0x01, 0x00]), Ok((Vec::new(), 2)));
  assert_eq!(events(&mut c), [Event::PushStream(id)]);
  c
}

#[test]
fn every_way_out_of_a_client_gives_the_buffer_back() {
  let head = request_headers_frame(PUSH_RESPONSE_200);
  nothing_is_lost(
    asking,
    at(0),
    &head,
    &head,
    &[
      ("reset by us", ANYWHERE, reset_by_us),
      ("reset by the peer", ANYWHERE, reset_by_the_peer),
      ("stopped", ANYWHERE, stopped),
      ("read", UNBLOCKED, read_well),
      ("dropped", UNBLOCKED, dropped),
    ],
  );
  nothing_is_lost(
    asking_with_a_push,
    push_stream(0),
    &head,
    &head,
    &[
      ("cancelled by the server", ANYWHERE, |c, _, _| {
        assert_eq!(server_cancels(c, 0), Ok(()));
      }),
      ("cancelled by us", ANYWHERE, |c, _, _| {
        assert_eq!(c.cancel_push(0), Ok(()));
      }),
      ("reset by us", ANYWHERE, reset_by_us),
      ("reset by the peer", ANYWHERE, reset_by_the_peer),
      ("read", UNBLOCKED, read_well),
      ("dropped", UNBLOCKED, dropped),
    ],
  );
  nothing_is_lost(
    asking,
    at(0),
    &push_promise_frame(0, PUSH_PROMISE_GET),
    &head,
    &[
      ("reset by us", ANYWHERE, reset_by_us),
      ("reset by the peer", ANYWHERE, reset_by_the_peer),
      ("stopped", ANYWHERE, stopped),
      ("read", UNBLOCKED, read_well),
      ("dropped", UNBLOCKED, dropped),
    ],
  );
}

/// What goes out for stream `id` when its driver drops the frames of a call in which
/// `octets` find no buffer: request 1 has it, with the first octets of `head`.
fn unheard<Ro: Role>(
  c: &mut Connection<Ro, General>,
  id: StreamId,
  octets: &[u8],
  head: &[u8],
) -> Vec<(StreamKind, Vec<u8>)> {
  assert_eq!(give(c, 1, &head[..HEADER + 1]), []);
  let mut scratch = [0; 256];
  let frames = c.handle_stream(id, &octets[..HEADER + 1], &mut scratch);
  assert!(frames.map(drop).is_ok());
  assert!(!c.is_stream_blocked(id));
  assert!(!c.is_failed());
  assert_eq!(line(c), (Vec::new(), 1));
  sent(c)
}

#[test]
fn a_section_that_waits_unheard_ends_its_stream() {
  let (head, _) = head();
  let cancelled = H3Error::RequestCancelled;
  // Of a request nothing was handed out.
  for table in [0, 4096] {
    let limits = Limits::new().with_max_held_heads(1).with_qpack(table, 0, 0);
    let mut s = started::<Server>(limits, &[]);
    for n in 0..2 {
      assert_eq!(provide(&mut s, n), Provided::Registered);
    }
    let mut out = unheard(&mut s, at(0), &head, &head);
    if table > 0 {
      // Stream Cancellation (RFC 9204 §4.4.2).
      let decoder = StreamKind::Existing(our_decoder::<Server>());
      assert_eq!(out.pop(), Some((decoder, std::vec![0x40])));
    }
    assert_eq!(out, aborts(at(0), H3Error::RequestRejected));
  }
  let trailers = request_headers_frame(&TRAILERS);
  let mut s = holding(1, 2);
  assert_eq!(give(&mut s, 0, &head).len(), 1);
  assert_eq!(
    unheard(&mut s, at(0), &trailers, &head),
    aborts(at(0), cancelled)
  );
  // Only a server may say that it has rejected a request.
  let head = request_headers_frame(PUSH_RESPONSE_200);
  let interim = request_headers_frame(&INTERIM);
  let promise = push_promise_frame(0, PUSH_PROMISE_GET);
  for octets in [&head, &interim, &promise] {
    assert_eq!(
      unheard(&mut asking(), at(0), octets, &head),
      aborts(at(0), cancelled)
    );
  }
  let mut c = asking();
  assert_eq!(give(&mut c, 0, &head).len(), 1);
  assert_eq!(
    unheard(&mut c, at(0), &trailers, &head),
    aborts(at(0), cancelled)
  );
  let id = push_stream(0);
  let code = cancelled.code();
  assert_eq!(
    unheard(&mut asking_with_a_push(), id, &head, &head),
    [(StreamKind::StopSending { id, code }, Vec::new())]
  );
}

#[test]
fn a_tunnel_whose_head_waits_unheard_ends() {
  let mut s = Connection::<Server>::new(Limits::new().with_max_held_heads(1));
  let _ = start_and_open_setup(&mut s, 3);
  for n in 0..2 {
    assert_eq!(
      s.provide_stream(StreamRole::Request, at(n)),
      Provided::Registered
    );
  }
  let head = request_headers_frame(&CONNECT_REQUEST);
  let begin = &head[..HEADER + 1];
  assert_eq!(read(&mut s, at(1), begin), Ok((Vec::new(), begin.len())));
  assert_eq!(read(&mut s, at(0), begin), Ok((Vec::new(), HEADER)));
  assert!(!s.is_failed(), "it waits like any other");
  s.reset_stream(at(1), CODE);
  assert_eq!(s.poll_event(), Some(waits_no_more(0)));
  assert_eq!(
    read(&mut s, at(0), &head[HEADER..]).map(|(got, _)| got.len()),
    Ok(1)
  );
  // And one that nobody hears of ends the connection.
  let mut s = Connection::<Server>::new(Limits::new().with_max_held_heads(1));
  let _ = start_and_open_setup(&mut s, 3);
  for n in 0..2 {
    let _ = s.provide_stream(StreamRole::Request, at(n));
  }
  assert_eq!(read(&mut s, at(1), begin), Ok((Vec::new(), begin.len())));
  drop(s.handle_stream(at(0), begin, &mut [0; 256]));
  assert_eq!(
    s.poll_event(),
    Some(Event::ConnError(H3Error::InternalError))
  );
}

mod held {
  use super::*;
  use proptest::prelude::*;

  /// How many requests there are.
  const STREAMS: usize = 6;

  /// One thing that happens to the requests of a server. The first number says which.
  #[derive(Debug, Clone, Copy)]
  enum Step {
    /// So many octets come, and the driver reads what comes out.
    Read(usize, usize),
    /// So many octets come, and the driver looks at the first frame alone.
    Peek(usize, usize),
    /// So many octets come, and the driver looks at nothing.
    Ignore(usize, usize),
    /// The peer ends the stream, if it has nothing more to say.
    End(usize),
    Answer(usize),
    Reset(usize),
    PeerReset(usize, u64),
    Stop(usize),
    PeerStops(usize),
    Events,
    Transmits,
  }

  fn step() -> impl Strategy<Value = Step> {
    let one = 0..STREAMS;
    let octets = prop_oneof![1usize..4, 1usize..20, Just(usize::MAX)];
    let code = prop_oneof![Just(CODE), Just(H3Error::NoError.code())];
    prop_oneof![
      10 => (one.clone(), octets.clone()).prop_map(|(n, len)| Step::Read(n, len)),
      2 => (one.clone(), octets.clone()).prop_map(|(n, len)| Step::Peek(n, len)),
      1 => (one.clone(), octets).prop_map(|(n, len)| Step::Ignore(n, len)),
      1 => one.clone().prop_map(Step::End),
      2 => prop_oneof![
        one.clone().prop_map(Step::Answer),
        one.clone().prop_map(Step::Reset),
      ],
      1 => (one.clone(), code).prop_map(|(n, code)| Step::PeerReset(n, code)),
      1 => one.clone().prop_map(Step::Stop),
      1 => one.prop_map(Step::PeerStops),
      4 => Just(Step::Events),
      1 => Just(Step::Transmits),
    ]
  }

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 2 } else { 512 }))]

    /// However the streams of a connection come, go and take turns, no buffer is lost and no
    /// stream waits in vain: whoever still reads at the end gets everything.
    #[test]
    fn no_buffer_is_lost_and_nobody_waits_in_vain(
      buffers in 1usize..=3,
      steps in proptest::collection::vec(step(), 1..=(if cfg!(miri) { 20 } else { 100 })),
    ) {
      let limits = Limits::new().with_max_held_heads(buffers).with_max_aborts(64);
      let mut s = started::<Server>(limits, &[]);
      let ids = core::array::from_fn::<_, STREAMS, _>(|n| at(n as u64));
      for id in ids {
        prop_assert_eq!(s.provide_stream(StreamRole::Request, id), Provided::Registered);
      }
      let mut stream = request_headers_frame(&GET_REQUEST);
      stream.extend_from_slice(&data_frame(b"body"));
      stream.extend_from_slice(&request_headers_frame(&TRAILERS));
      // How far each stream has come.
      let mut from = [0; STREAMS];
      let come = |from: &[usize; STREAMS], n: usize, len: usize| {
        let end = from[n].saturating_add(len).min(stream.len());
        from[n]..end
      };
      for step in steps {
        match step {
          Step::Read(n, len) => match read(&mut s, ids[n], &stream[come(&from, n, len)]) {
            Ok((_, taken)) => from[n] += taken,
            Err(e) => prop_assert_eq!(e, Error::Blocked),
          },
          Step::Peek(n, len) => {
            let octets = come(&from, n, len);
            let mut scratch = [0; 256];
            // With a frame in hand it does not learn whether something behind it waits.
            let looked = s
              .handle_stream(ids[n], &stream[octets.clone()], &mut scratch)
              .map(|mut frames| {
                let more = matches!(frames.next(), Ok(Some(_)));
                (more, frames.taken())
              });
            if let Ok((more, taken)) = looked {
              from[n] = if more { octets.end } else { octets.start + taken };
              prop_assert!(!more || !s.is_stream_blocked(ids[n]));
            }
          }
          Step::Ignore(n, len) => {
            let octets = come(&from, n, len);
            let mut scratch = [0; 256];
            if s.handle_stream(ids[n], &stream[octets.clone()], &mut scratch).map(drop).is_ok() {
              from[n] = octets.end;
              prop_assert!(!s.is_stream_blocked(ids[n]));
            }
          }
          Step::End(n) => {
            if from[n] == stream.len() {
              prop_assert_ne!(s.handle_stream_fin(ids[n]), Err(Error::Blocked));
            }
          }
          Step::Answer(n) => {
            if s.send_response(ids[n], &RESPONSE[..], true).is_ok() {
              drain_transmits(&mut s);
              let _ = s.finish(ids[n]);
            }
          }
          Step::Reset(n) => s.reset_stream(ids[n], CODE),
          Step::PeerReset(n, code) => {
            s.handle_stream_reset(ids[n], code);
            from[n] = stream.len();
          }
          Step::Stop(n) => s.stop_receiving(ids[n], CODE),
          Step::PeerStops(n) => s.handle_stop_sending(ids[n]),
          Step::Events => {
            events(&mut s);
          }
          Step::Transmits => {
            drain_transmits(&mut s);
          }
        }
        prop_assert!(!s.is_failed());
        let (waiting, away) = s.streams.line(&ids);
        prop_assert!(away as usize <= buffers);
        prop_assert!(waiting.iter().all(|id| s.is_stream_blocked(*id)));
      }
      let mut moves = true;
      while moves {
        moves = !events(&mut s).is_empty();
        for n in 0..STREAMS {
          if let Ok((_, taken)) = read(&mut s, ids[n], &stream[from[n]..]) {
            from[n] += taken;
            moves |= taken > 0;
          }
        }
      }
      prop_assert_eq!(from, [stream.len(); STREAMS]);
      prop_assert_eq!(s.streams.line(&ids), (Vec::new(), 0));
      prop_assert!(!s.is_failed());
    }
  }
}
