//! Priorities that overtake their request: a PRIORITY_UPDATE comes on the control stream,
//! and the request on its own.

use super::{
  heads::{read, started},
  *,
};

/// How many requests can have a priority before they are here.
const PLACES: u64 = 32;

const fn at(n: u64) -> StreamId {
  StreamId::new(4 * n)
}

fn priority(urgency: u64, incremental: bool) -> Priority {
  Priority::new((urgency % 8) as u8, incremental).expect("an urgency")
}

/// The client gives `priority` to request `id`. The driver takes the event, which comes for
/// every update.
fn update<Mo: Mode>(s: &mut Connection<Server, Mo>, id: StreamId, priority: Priority) {
  let mut frame = [0u8; 32];
  let n = frame::encode_priority_update(PriorityTarget::Request(id), priority, &mut frame)
    .expect("a small frame");
  assert_eq!(feed_control(s, &frame[..n]), Ok(()));
  assert_eq!(
    s.poll_event(),
    Some(Event::PriorityUpdate(PriorityUpdate::for_request(
      id, priority
    )))
  );
  assert_eq!(s.poll_event(), None);
}

/// The requests of the first `upto` that have a priority.
fn known(s: &Connection<Server, General>, upto: u64) -> Vec<u64> {
  (0..upto)
    .filter(|n| s.stream_priority(at(*n)).is_some())
    .collect()
}

/// The request `id` comes, is answered, and is gone.
fn serve(s: &mut Connection<Server, General>, id: StreamId) {
  assert_eq!(
    s.provide_stream(StreamRole::Request, id),
    Provided::Registered
  );
  let request = request_headers_frame(&GET_REQUEST[..]);
  let (got, _) = read(s, id, &request).expect("a request");
  assert_eq!(got.len(), 1);
  assert_eq!(s.handle_stream_fin(id), Ok(()));
  let mut out = Vec::new();
  s.send_response_into(id, &RESPONSE[..], true, &mut out)
    .expect("an answer");
  s.finish(id).expect("the end");
  drain_transmits(s);
  assert!(s.stream_is_gone(id));
}

#[test]
fn an_update_overtakes_its_request() {
  let mut s = started::<Server>(Limits::new(), &[]);
  assert_eq!(s.stream_priority(at(2)), None);
  update(&mut s, at(2), priority(1, false));
  assert_eq!(s.stream_priority(at(2)), Some(priority(1, false)));
  // The last one counts.
  update(&mut s, at(2), priority(5, true));
  assert_eq!(s.stream_priority(at(2)), Some(priority(5, true)));
  assert_eq!(
    s.provide_stream(StreamRole::Request, at(2)),
    Provided::Registered
  );
  assert_eq!(s.stream_priority(at(2)), Some(priority(5, true)));
  // One that comes after its request counts as before.
  update(&mut s, at(2), priority(0, false));
  assert_eq!(s.stream_priority(at(2)), Some(priority(0, false)));
  // Another request has none, whatever came for its neighbours.
  update(&mut s, at(3), priority(7, false));
  let _ = s.provide_stream(StreamRole::Request, at(1));
  assert_eq!(s.stream_priority(at(1)), None);
  assert_eq!(known(&s, 8), [2, 3]);
}

/// An update that the driver has not heard of yet counts already.
#[test]
fn an_early_priority_does_not_wait_for_its_event() {
  let mut s = started::<Server>(Limits::new(), &[]);
  let mut frame = [0u8; 32];
  let n = frame::encode_priority_update(
    PriorityTarget::Request(at(0)),
    priority(2, true),
    &mut frame,
  )
  .expect("a small frame");
  assert_eq!(feed_control(&mut s, &frame[..n]), Ok(()));
  let _ = s.provide_stream(StreamRole::Request, at(0));
  assert_eq!(s.stream_priority(at(0)), Some(priority(2, true)));
  assert!(matches!(s.poll_event(), Some(Event::PriorityUpdate(_))));
}

#[test]
fn early_updates_are_bounded() {
  let mut s = started::<Server>(Limits::new(), &[]);
  assert!(s.extras.is_none(), "no memory before the first");
  for n in 0..1000 {
    update(&mut s, at(n), priority(n, n % 2 == 0));
  }
  let newest: Vec<_> = (1000 - PLACES..1000).collect();
  assert_eq!(known(&s, 1000), newest);
  for n in newest {
    assert_eq!(
      s.stream_priority(at(n)),
      Some(priority(n, n % 2 == 0)),
      "request {n}"
    );
  }
  // One for a new stream still counts, and a request that comes gives its place back.
  update(&mut s, at(1000), priority(3, false));
  let _ = s.provide_stream(StreamRole::Request, at(1000));
  assert_eq!(s.stream_priority(at(1000)), Some(priority(3, false)));
  assert_eq!(known(&s, 1000).len() as u64, PLACES - 1);
  update(&mut s, at(1001), priority(3, false));
  assert_eq!(known(&s, 1000).len() as u64, PLACES - 1);
  assert!(!s.is_failed());
}

/// Which one is the oldest: a request that is spoken of again has a new one.
#[test]
fn the_oldest_gives_up_its_place() {
  let mut s = started::<Server>(Limits::new(), &[]);
  for n in (0..PLACES).rev() {
    update(&mut s, at(n), priority(1, false));
  }
  // The highest ID was the first, so it is the next to go, unless it is spoken of again.
  update(&mut s, at(PLACES - 1), priority(2, false));
  update(&mut s, at(500), priority(2, false));
  let kept: Vec<_> = (0..PLACES).filter(|n| *n != PLACES - 2).collect();
  assert_eq!(known(&s, PLACES), kept);
  assert_eq!(s.stream_priority(at(PLACES - 1)), Some(priority(2, false)));
}

#[test]
fn an_update_for_a_stream_that_is_gone() {
  let mut s = started::<Server>(Limits::new(), &[]);
  update(&mut s, at(0), priority(1, false));
  serve(&mut s, at(0));
  assert_eq!(s.stream_priority(at(0)), None, "it went with its request");
  // Updates that crossed the end of the answer hold one place, however many there are.
  for n in 0..100 {
    update(&mut s, at(0), priority(n, false));
  }
  assert_eq!(known(&s, 8), [0]);
  for n in 1..PLACES {
    update(&mut s, at(n), priority(6, true));
  }
  assert_eq!(known(&s, 100).len() as u64, PLACES);
  // A new stream does not get an old priority, and those that wait for theirs do.
  let _ = s.provide_stream(StreamRole::Request, at(PLACES));
  assert_eq!(s.stream_priority(at(PLACES)), None);
  for n in 1..PLACES {
    let _ = s.provide_stream(StreamRole::Request, at(n));
    assert_eq!(s.stream_priority(at(n)), Some(priority(6, true)));
  }
}

/// A [`Tunnel`] server has one request, and keeps nothing for others.
#[test]
fn a_tunnel_keeps_none() {
  let mut s = Connection::<Server, Tunnel>::new(Limits::new());
  let _ = start_and_open_setup(&mut s, 3);
  assert_eq!(feed_control(&mut s, &peer_control_settings(&[])), Ok(()));
  update(&mut s, at(0), priority(1, false));
  assert_eq!(s.stream_priority(at(0)), None);
  assert!(s.extras.is_none());
}
