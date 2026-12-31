//! What happens at the bounds of [`Limits`] when they are reached.

use super::{
  heads::{read, sent, started},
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
