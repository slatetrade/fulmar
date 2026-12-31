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
