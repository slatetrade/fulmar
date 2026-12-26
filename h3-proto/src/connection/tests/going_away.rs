//! A shutdown in two steps: the announcement, which stops the peer alone, and the GOAWAY
//! that says where the line is.

use super::{
  heads::{Got, owned, read, sent, started},
  *,
};

/// The largest identifiers there are: a server's GOAWAY carries a stream ID, a client's a
/// push ID.
const LAST_REQUEST: u64 = (1 << 62) - 4;
const LAST_PUSH: u64 = (1 << 62) - 1;

const fn last<Ro: Role>() -> u64 {
  if Ro::IS_CLIENT {
    LAST_PUSH
  } else {
    LAST_REQUEST
  }
}

/// Our own control stream in the connections that `started` gives.
const fn our_control<Ro: Role>() -> StreamId {
  StreamId::new(if Ro::IS_CLIENT { 2 } else { 3 })
}

fn at(n: u64) -> StreamId {
  StreamId::new(4 * n)
}

/// What the connection sends now is a GOAWAY that carries `id`. Its octets.
fn goaway_of<Ro: Role>(c: &mut Connection<Ro, General>, id: u64) -> Vec<u8> {
  let frame = goaway_frame(id);
  assert_eq!(
    sent(c),
    [(StreamKind::Existing(our_control::<Ro>()), frame.clone())]
  );
  frame
}

fn events<Ro: Role>(c: &mut Connection<Ro, General>) -> Vec<Event> {
  core::iter::from_fn(|| c.poll_event()).collect()
}

/// Both aborts that turn request `id` down.
fn rejection(id: StreamId) -> [(StreamKind, Vec<u8>); 2] {
  let code = H3Error::RequestRejected.code();
  [
    (StreamKind::ResetStream { id, code }, Vec::new()),
    (StreamKind::StopSending { id, code }, Vec::new()),
  ]
}

#[test]
fn two_goaways_lose_no_request() {
  let mut client = started::<Client>(Limits::new(), &[]);
  let mut server = started::<Server>(Limits::new(), &[]);
  // Eleven requests are on their way when the server announces its end.
  let requests: Vec<_> = (0..11)
    .map(|n| {
      let mut out = Vec::new();
      client
        .open_request_into(at(n), &GET_REQUEST[..], &mut out)
        .expect("a request");
      (at(n), out)
    })
    .collect();
  assert_eq!(server.announce_goaway(), Ok(()));
  let frame = goaway_of(&mut server, LAST_REQUEST);
  assert_eq!(feed_control(&mut client, &frame), Ok(()));
  assert_eq!(events(&mut client), [Event::GoAway(LAST_REQUEST)]);
  // The client opens nothing from then on, and what it has opened goes on.
  let mut out = Vec::new();
  assert_eq!(
    client.open_request(at(11), &GET_REQUEST[..]),
    Err(Error::GoingAway)
  );
  assert_eq!(
    client.open_request_into(at(11), &GET_REQUEST[..], &mut out),
    Err(Error::GoingAway)
  );
  assert_eq!((sent(&mut client), out), (Vec::new(), Vec::new()));

  // Ten of the eleven arrive, the last ones first, and each gets its answer.
  let (late, in_time) = requests.split_last().expect("eleven requests");
  for (id, request) in in_time.iter().rev() {
    assert_eq!(
      server.provide_stream(StreamRole::Request, *id),
      Provided::Registered
    );
    assert_eq!(
      read(&mut server, *id, request),
      Ok((
        std::vec![Got::Request(owned(&GET_REQUEST[..]))],
        request.len()
      ))
    );
  }
  assert_eq!(server.goaway(), Ok(Some(40)));
  let frame = goaway_of(&mut server, 40);
  assert_eq!(feed_control(&mut client, &frame), Ok(()));
  assert_eq!(events(&mut client), [Event::GoAway(40)]);
  assert_eq!(client.peer_goaway(), Some(40));
  for (id, _) in in_time {
    let mut answer = Vec::new();
    server
      .send_response_into(*id, &RESPONSE[..], true, &mut answer)
      .expect("an answer");
    let start = server.start_data(*id, 4, true).expect("a body");
    answer.extend_from_slice(start.header());
    answer.extend_from_slice(b"done");
    assert_eq!(
      read(&mut client, *id, &answer),
      Ok((
        std::vec![
          Got::Response(owned(&RESPONSE[..])),
          Got::Data(b"done".to_vec())
        ],
        answer.len()
      ))
    );
    assert_eq!(client.handle_stream_fin(*id), Ok(()));
  }

  // The one that comes too late is turned down, so that the client may try it elsewhere.
  let (id, request) = late;
  assert_eq!(
    server.provide_stream(StreamRole::Request, *id),
    Provided::Rejected
  );
  assert_eq!(sent(&mut server), rejection(*id));
  assert_eq!(
    read(&mut server, *id, request),
    Ok((Vec::new(), request.len()))
  );
  client.handle_stream_reset(*id, H3Error::RequestRejected.code());
  assert!(!client.is_failed() && !server.is_failed());
}

#[test]
fn an_announcement_alone() {
  let mut s = started::<Server>(Limits::new(), &[]);
  let _ = s.provide_stream(StreamRole::Request, at(0));
  assert_eq!(s.announce_goaway(), Ok(()));
  let _ = goaway_of(&mut s, LAST_REQUEST);
  assert_eq!(s.announce_goaway(), Ok(()));
  // The server goes on for as long as it likes, up to the stream ID before the last one.
  let request = request_headers_frame(&GET_REQUEST[..]);
  for id in (1..100).map(at).chain([StreamId::new(LAST_REQUEST - 4)]) {
    assert_eq!(
      s.provide_stream(StreamRole::Request, id),
      Provided::Registered
    );
    assert_eq!(
      read(&mut s, id, &request),
      Ok((
        std::vec![Got::Request(owned(&GET_REQUEST[..]))],
        request.len()
      ))
    );
    let mut answer = Vec::new();
    s.send_response_into(id, &RESPONSE[..], true, &mut answer)
      .expect("an answer");
    s.finish(id).expect("the end");
    assert_eq!(s.handle_stream_fin(id), Ok(()));
    assert_eq!(sent(&mut s).len(), 1, "a FIN, and no abort");
  }
  assert!(!s.is_terminal());
  // A request on the last one is what the frame itself turns down.
  let last = StreamId::new(LAST_REQUEST);
  assert_eq!(
    s.provide_stream(StreamRole::Request, last),
    Provided::Rejected
  );
  assert_eq!(sent(&mut s), rejection(last));
  // So there is a line to draw, and the client hears of it only once.
  assert_eq!(s.goaway(), Ok(Some(LAST_REQUEST)));
  let frame = goaway_of(&mut s, LAST_REQUEST);
  let mut c = started::<Client>(Limits::new(), &[]);
  assert_eq!(feed_control(&mut c, &[&frame[..], &frame].concat()), Ok(()));
  assert_eq!(events(&mut c), [Event::GoAway(LAST_REQUEST)]);
}

#[test]
fn nothing_is_announced_once_the_identifiers_are_spent() {
  let mut s = started::<Server>(Limits::new(), &[]);
  let _ = s.provide_stream(StreamRole::Request, StreamId::new(LAST_REQUEST));
  assert_eq!(s.announce_goaway(), Ok(()));
  assert_eq!(s.goaway(), Ok(None));
  assert_eq!(s.announce_goaway(), Ok(()));
  assert_eq!(sent(&mut s), []);
}

#[test]
fn a_client_that_announces_goes_on() {
  let mut c = started::<Client>(Limits::new(), &[]);
  let mut s = started::<Server>(Limits::new(), &[]);
  c.set_max_push_id(3).expect("pushes are welcome");
  let frame = sent(&mut c).remove(0).1;
  assert_eq!(feed_control(&mut s, &frame), Ok(()));
  assert_eq!(events(&mut s), [Event::MaxPushId(3)]);
  // A push is on its way when the client announces its end.
  let mut request = Vec::new();
  c.open_request_into(at(0), &GET_REQUEST[..], &mut request)
    .expect("a request");
  let _ = s.provide_stream(StreamRole::Request, at(0));
  let _ = read(&mut s, at(0), &request).expect("a request");
  s.send_push_promise(at(0), 0, PUSH_PROMISE_GET)
    .expect("a promise");
  let promise = sent(&mut s).remove(0).1;

  assert_eq!(c.announce_goaway(), Ok(()));
  let frame = goaway_of(&mut c, LAST_PUSH);
  assert_eq!(feed_control(&mut s, &frame), Ok(()));
  assert_eq!(events(&mut s), [Event::GoAway(LAST_PUSH)]);
  // Its GOAWAY speaks of pushes, so requests go on, in both ways.
  c.open_request(at(1), &GET_REQUEST[..]).expect("a request");
  assert_eq!(sent(&mut c).len(), 1);
  c.open_request_into(at(2), &GET_REQUEST[..], &mut request)
    .expect("a request");
  // The server promises nothing new, and what it had promised still counts.
  assert_eq!(
    s.send_push_promise(at(0), 1, PUSH_PROMISE_GET),
    Err(Error::GoingAway)
  );
  let (got, _) = read(&mut c, at(0), &promise).expect("a promise");
  assert!(matches!(got.as_slice(), [Got::Promise(0, _)]));

  assert_eq!(c.goaway(), Ok(Some(1)));
  let frame = goaway_of(&mut c, 1);
  assert_eq!(feed_control(&mut s, &frame), Ok(()));
  assert_eq!(events(&mut s), [Event::GoAway(1)]);
  assert_eq!(
    c.open_request(at(3), &GET_REQUEST[..]),
    Err(Error::GoingAway)
  );
  assert!(!c.is_failed() && !s.is_failed());
}

#[test]
fn a_tunnel_opens_after_an_announcement() {
  let mut c = client_after_peer_settings(&[0x08, 0x01]);
  assert_eq!(c.announce_goaway(), Ok(()));
  c.open_with(&CONNECT_REQUEST[..]).expect("a tunnel");
  assert!(
    sent(&mut c)
      .iter()
      .any(|(kind, _)| *kind == StreamKind::OpenRequest)
  );
}

#[test]
fn a_second_goaway_from_the_peer() {
  fn each<Ro: Role>(first: u64) {
    let mut c = started::<Ro>(Limits::new(), &[]);
    for id in [first, 8, 0] {
      assert_eq!(feed_control(&mut c, &goaway_frame(id)), Ok(()));
      assert_eq!(events(&mut c), [Event::GoAway(id)]);
      // The same one again says nothing new.
      assert_eq!(feed_control(&mut c, &goaway_frame(id)), Ok(()));
      assert_eq!(events(&mut c), []);
      assert_eq!(c.peer_goaway(), Some(id));
    }
    assert_eq!(
      feed_control(&mut c, &goaway_frame(4)),
      Err(H3Error::IdError)
    );
    assert_eq!(events(&mut c), [Event::ConnError(H3Error::IdError)]);
  }
  each::<Client>(LAST_REQUEST);
  each::<Server>(LAST_PUSH);
}

#[test]
fn an_announcement_has_the_errors_of_goaway() {
  fn each<Ro: Role>() {
    let mut c = Connection::<Ro, Tunnel>::new(Limits::new());
    assert_eq!(c.announce_goaway(), Err(Error::Closed));
    // Before `start` there is no control stream, and after this there will be none.
    c.close();
    assert_eq!(c.announce_goaway(), Err(Error::Closed));

    // A tunnel that closes after `start` still has one.
    let mut c = Connection::<Ro, Tunnel>::new(Limits::new());
    let _ = start_and_open_setup(&mut c, our_control::<Ro>().get());
    c.close();
    assert_eq!(c.announce_goaway(), Ok(()));
    assert_eq!(
      sent(&mut c),
      [(
        StreamKind::Existing(our_control::<Ro>()),
        goaway_frame(last::<Ro>())
      )]
    );

    let mut c = started::<Ro>(Limits::new(), &[]);
    c.fail(H3Error::InternalError);
    assert_eq!(c.announce_goaway(), Err(Error::Closed));
  }
  each::<Client>();
  each::<Server>();
}

/// An announcement waits for the control stream and for our SETTINGS, as `goaway` does.
#[test]
fn an_announcement_waits_for_the_settings() {
  let mut s = Connection::<Server, General>::new(Limits::new());
  s.start().expect("start");
  assert_eq!(s.announce_goaway(), Ok(()));
  let settings = s.poll_transmit().expect("the control stream").len();
  s.consume_transmit(settings - 1);
  let _ = s.provide_stream(StreamRole::ControlOut, our_control::<Server>());
  let control: Vec<_> = sent(&mut s)
    .into_iter()
    .filter(|(kind, _)| *kind == StreamKind::Existing(our_control::<Server>()))
    .map(|(_, octets)| octets)
    .collect();
  assert_eq!(control[0].len(), 1, "the rest of the SETTINGS");
  assert_eq!(control[1..], [goaway_frame(LAST_REQUEST)]);
}

/// One step of a shutdown, and of what goes on beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Step {
  Announce,
  GoAway,
  /// The next request stream: on a server it arrives, a client opens it.
  Request,
  /// The driver asks for a transmit. It has written the one before if it said nothing.
  Poll,
  /// The driver could write nothing of the transmit that it holds, and says so.
  WroteNothing,
  /// The driver could write one more octet of it, and says so.
  WroteOne,
}

const STEPS: [Step; 6] = [
  Step::Announce,
  Step::GoAway,
  Step::Request,
  Step::Poll,
  Step::WroteNothing,
  Step::WroteOne,
];

/// What a driver has put on the control stream behind our SETTINGS.
#[derive(Default)]
struct Wire {
  octets: Vec<u8>,
  /// What the driver holds of a GOAWAY that the connection has lent. It counts as written
  /// when the driver asks for the next transmit and has not said how much it wrote.
  lent: Vec<u8>,
  said: bool,
  /// Whether `lent` belongs to the announcement, and whether an octet of that is out.
  of_first: bool,
  first_is_out: bool,
}

impl Wire {
  /// The driver could write `n` octets of what it holds, and says so.
  fn wrote<Ro: Role>(&mut self, c: &mut Connection<Ro, General>, n: usize) {
    c.consume_transmit(n);
    self.said = true;
    self.put(n);
  }

  fn put(&mut self, n: usize) {
    let n = n.min(self.lent.len());
    self.octets.extend(self.lent.drain(..n));
    self.first_is_out |= self.of_first && n > 0;
  }

  /// The driver asks for a transmit. Whether there was one.
  fn poll<Ro: Role>(&mut self, c: &mut Connection<Ro, General>) -> bool {
    if !self.said {
      self.put(usize::MAX);
    }
    self.lent.clear();
    self.said = false;
    let Some(t) = c.poll_transmit() else {
      return false;
    };
    match t.kind() {
      StreamKind::Existing(id) => {
        assert_eq!(id, our_control::<Ro>());
        self.lent.extend_from_slice(t.bytes());
      }
      StreamKind::ResetStream { .. } | StreamKind::StopSending { .. } => {}
      other => panic!("nothing else waits: {other:?}"),
    }
    // A frame that begins tells which it is: the largest identifier takes 8 octets.
    if let [0x07, len, ..] = self.lent.as_slice() {
      self.of_first = *len == 8;
    }
    true
  }
}

/// Runs the steps on a connection whose control stream is open, and compares what went out
/// with what has to. `request` says whether the next request was taken.
fn shut_down<Ro: Role>(
  steps: &[Step],
  request: impl Fn(&mut Connection<Ro, General>, StreamId) -> bool,
) {
  let mut c = started::<Ro>(Limits::new(), &[]);
  let mut wire = Wire::default();
  let mut requests = 0;
  let mut accepted = 0;
  let mut announced = false;
  let mut line = None;
  for step in steps {
    match step {
      Step::Announce => {
        assert_eq!(c.announce_goaway(), Ok(()));
        announced |= line.is_none();
      }
      Step::GoAway => {
        let id = c.goaway().expect("the connection lives");
        // The line is right above what was accepted, and a repeat does not move it.
        assert_eq!(id, line.or(Some(accepted)));
        line = id;
      }
      Step::Request => {
        let taken = request(&mut c, at(requests));
        requests += 1;
        assert_eq!(taken, line.is_none(), "{steps:?}");
        if taken && !Ro::IS_CLIENT {
          accepted = at(requests).get();
        }
      }
      Step::Poll => {
        let _ = wire.poll(&mut c);
      }
      Step::WroteNothing => wire.wrote(&mut c, 0),
      Step::WroteOne => wire.wrote(&mut c, 1),
    }
  }
  while wire.poll(&mut c) {}
  // An announcement of which nothing was out when the real one came has not gone at all.
  let mut want = Vec::new();
  if announced && (line.is_none() || wire.first_is_out) {
    want.extend_from_slice(&goaway_frame(last::<Ro>()));
  }
  if let Some(id) = line {
    want.extend_from_slice(&goaway_frame(id));
  }
  assert_eq!(wire.octets, want, "{steps:?}");
  // The peer takes them all: no identifier is above the one before.
  if Ro::IS_CLIENT {
    let mut peer = started::<Server>(Limits::new(), &[]);
    assert_eq!(feed_control(&mut peer, &wire.octets), Ok(()));
  } else {
    let mut peer = started::<Client>(Limits::new(), &[]);
    assert_eq!(feed_control(&mut peer, &wire.octets), Ok(()));
  }
}

/// The steps on a server, whose requests arrive, and on a client, which opens them.
fn shut_both_down(steps: &[Step]) {
  shut_down::<Server>(steps, |s, id| {
    s.provide_stream(StreamRole::Request, id) == Provided::Registered
  });
  shut_down::<Client>(steps, |c, id| {
    c.open_request_into(id, &GET_REQUEST[..], &mut Vec::new())
      .is_ok()
  });
}

/// Every order of the two calls, of requests between them, and of a driver that has written
/// the frames, a part of them or nothing.
#[test]
fn the_identifier_never_grows() {
  let count = if cfg!(miri) { 3 } else { 5 };
  let mut steps = std::vec![Step::Announce; count];
  for mut order in 0..STEPS.len().pow(count as u32) {
    for step in &mut steps {
      *step = STEPS[order % STEPS.len()];
      order /= STEPS.len();
    }
    shut_both_down(&steps);
  }
  // Longer ones, for a frame that goes out in more than two pieces.
  for between in STEPS {
    for behind in STEPS {
      shut_both_down(&[
        Step::Announce,
        Step::Poll,
        Step::WroteOne,
        between,
        Step::Poll,
        Step::GoAway,
        behind,
        Step::Request,
        Step::Poll,
        Step::WroteOne,
      ]);
    }
  }
}
