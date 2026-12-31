//! The ways out that leave the octets to the driver: `open_request_into`,
//! `send_response_into`, `send_trailers_into` and `start_data`, against those through the
//! ring.

use super::{
  heads::{FIRST, Got, REQUEST, TABLE, owned, peer_encoder, read, sent, started},
  *,
};
use std::collections::BTreeMap;

const NEXT: StreamId = StreamId::new(4);

const UNEXPECTED: Error = Error::Protocol(H3Error::FrameUnexpected);
const MALFORMED: Error = Error::Protocol(H3Error::MessageError);
const NOT_THIS_ID: Error = Error::Protocol(H3Error::StreamCreation);

/// Our encoder may put up to 4,096 octets into the peer's table.
fn encoding() -> Limits {
  Limits::new().with_qpack(0, 0, 4096)
}

/// A server that has seen a request on [`REQUEST`] whose method is `method`.
fn answering(limits: Limits, settings: &[u8], method: &str) -> Connection<Server, General> {
  let mut s = started::<Server>(limits, settings);
  see_request(&mut s, REQUEST, method);
  s
}

fn see_request(s: &mut Connection<Server, General>, id: StreamId, method: &str) {
  let _ = s.provide_stream(StreamRole::Request, id);
  let request = request_headers_frame(&[
    (":method", method),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "a"),
  ]);
  assert!(matches!(
    read(s, id, &request)
      .as_ref()
      .map(|(got, _)| got.as_slice()),
    Ok([Got::Request(_)])
  ));
}

/// What a stream has sent: its octets, and whether its end is among them.
type Wire = BTreeMap<u64, (Vec<u8>, bool)>;

/// Writes all that waits for `poll_transmit` to the wire.
fn flush<Ro: Role>(c: &mut Connection<Ro, General>, wire: &mut Wire) {
  while let Some(t) = c.poll_transmit() {
    let StreamKind::Existing(id) = t.kind() else {
      panic!("no stream is opened or given up here");
    };
    let (octets, end) = wire.entry(id.get()).or_default();
    octets.extend_from_slice(t.bytes());
    *end |= t.fin();
  }
}

/// `n` octets of a body.
fn body(n: usize) -> Vec<u8> {
  (0..n).map(|n| n as u8).collect()
}

/// Something that a driver asks for on a stream.
#[derive(Debug, Clone)]
enum Step {
  /// A head: an answer with this status, or a request; with a `Content-Length` or without.
  /// `last` is what the driver says of an answer.
  Head {
    status: u16,
    length: Option<usize>,
    last: bool,
    field: u8,
  },
  Data(usize),
  Trailers {
    good: bool,
  },
  End,
}

/// Which way the octets take.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
  Ring,
  Driver,
}

fn head_fields(server: bool, step: &Step) -> Fields {
  let Step::Head {
    status,
    length,
    field,
    ..
  } = step
  else {
    panic!("a head");
  };
  let mut fields = if server {
    std::vec![(":status".to_string(), status.to_string())]
  } else {
    GET_REQUEST
      .iter()
      .map(|(name, value)| (name.to_string(), value.to_string()))
      .collect()
  };
  if let Some(length) = length {
    fields.push(("content-length".to_string(), length.to_string()));
  }
  match field % 4 {
    0 => {}
    1 => fields.push((FIRST.0.to_string(), FIRST.1.to_string())),
    2 => fields.push(("x-long".to_string(), "v".repeat(300))),
    _ => fields.push(("X-Bad".to_string(), "not in lower case".to_string())),
  }
  fields
}

type Fields = Vec<(String, String)>;

/// Fields that a driver gives.
struct Given<'a>(&'a Fields);

impl Headers for Given<'_> {
  fn for_each(&self, f: &mut dyn FnMut(crate::headers::HeaderField<'_>)) -> Result<(), Error> {
    for (name, value) in self.0 {
      f(crate::headers::HeaderField::new(name, value.as_bytes()));
    }
    Ok(())
  }
}

/// One of the two connections that are compared.
struct Side<Ro: Role> {
  way: Way,
  connection: Connection<Ro, General>,
  wire: Wire,
}

impl<Ro: Role> Side<Ro> {
  /// The part of a step that is the same for both roles.
  fn go_on(&mut self, id: StreamId, step: &Step) -> Result<(), Error> {
    let c = &mut self.connection;
    match (self.way, step) {
      (_, Step::Head { .. }) => panic!("the caller does this"),
      (Way::Ring, Step::Trailers { good }) => c.send_trailers(id, trailers(*good)),
      (Way::Ring, Step::End) => c.finish(id),
      (Way::Driver, Step::Trailers { good }) => {
        let (octets, _) = self.wire.entry(id.get()).or_default();
        c.send_trailers_into(id, trailers(*good), octets)
      }
      // The payload of a body has this way alone.
      (_, Step::Data(_)) | (Way::Driver, Step::End) => {
        let (len, end) = match step {
          Step::Data(n) => (*n, false),
          _ => (0, true),
        };
        let start = c.start_data(id, len, end)?;
        assert_eq!((start.len(), start.end_stream()), (len, end));
        let (octets, ended) = self.wire.entry(id.get()).or_default();
        octets.extend_from_slice(start.header());
        octets.extend_from_slice(&body(len));
        *ended |= end;
        Ok(())
      }
    }
  }
}

fn trailers(good: bool) -> &'static [(&'static str, &'static str)] {
  if good {
    &[("x-check", "ok"), FIRST]
  } else {
    &[(":status", "200")]
  }
}

mod both {
  use super::*;
  use proptest::prelude::*;

  fn step() -> impl Strategy<Value = Step> {
    let head = (
      prop_oneof![Just(103u16), Just(200), Just(204), Just(304), Just(404)],
      prop_oneof![
        3 => Just(None),
        1 => (0usize..40).prop_map(Some)
      ],
      prop::bool::weighted(0.8),
      any::<u8>(),
    )
      .prop_map(|(status, length, honest, field)| Step::Head {
        status,
        length,
        last: (status >= 200) == honest,
        field,
      });
    prop_oneof![
      3 => head,
      4 => prop_oneof![1usize..40, 60usize..70, 16_380usize..16_390].prop_map(Step::Data),
      1 => prop::bool::weighted(0.8).prop_map(|good| Step::Trailers { good }),
      1 => Just(Step::End),
    ]
  }

  fn run<Ro: Role>(
    dynamic: bool,
    steps: &[(bool, Step)],
    head: impl Fn(&mut Side<Ro>, StreamId, &Step) -> Result<(), Error>,
    ready: impl Fn(&mut Connection<Ro, General>),
  ) -> Wire {
    let (limits, settings): (_, &[u8]) = if dynamic {
      (encoding(), &TABLE)
    } else {
      (Limits::new(), &[])
    };
    let mut sides = [Way::Ring, Way::Driver].map(|way| {
      let mut connection = started::<Ro>(limits, settings);
      ready(&mut connection);
      drain_transmits(&mut connection);
      Side {
        way,
        connection,
        wire: Wire::new(),
      }
    });
    for (at, (first, step)) in steps.iter().enumerate() {
      let id = if *first { REQUEST } else { NEXT };
      let [ring, driver] = sides.each_mut().map(|side| {
        let answer = match step {
          Step::Head { .. } => head(side, id, step),
          _ => side.go_on(id, step),
        };
        flush(&mut side.connection, &mut side.wire);
        // A call that failed may have made an empty entry.
        side
          .wire
          .retain(|_, (octets, end)| !octets.is_empty() || *end);
        answer
      });
      assert_eq!(ring, driver, "step {at} of {steps:?}");
      let [ring, driver] = &sides;
      assert!(ring.wire == driver.wire, "after step {at} of {steps:?}");
      for id in [REQUEST, NEXT] {
        assert_eq!(
          ring.connection.stream_is_gone(id),
          driver.connection.stream_is_gone(id)
        );
      }
    }
    let [ring, _] = sides;
    ring.wire
  }

  /// Whatever a server is allowed to send is a good message for its client, which asked for
  /// [`REQUEST`] with GET and for [`NEXT`] with HEAD.
  fn is_good(wire: &Wire) {
    let mut c = started::<Client>(Limits::new().with_qpack(4096, 4, 0), &[]);
    let mut head = GET_REQUEST;
    head[0].1 = "HEAD";
    c.open_request(REQUEST, &GET_REQUEST[..])
      .expect("a request");
    c.open_request(NEXT, &head[..]).expect("a request");
    let nothing = (Vec::new(), false);
    let encoder = peer_encoder::<Client>();
    for id in [encoder, REQUEST, NEXT] {
      let (octets, ended) = wire.get(&id.get()).unwrap_or(&nothing);
      let read = read(&mut c, id, octets).map(|(_, taken)| taken);
      assert_eq!(read, Ok(octets.len()));
      if *ended {
        assert_eq!(c.handle_stream_fin(id), Ok(()));
      }
    }
  }

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(if cfg!(miri) { 2 } else { 256 }))]

    /// The driver's way gives the same octets for each stream as the ring's, the same
    /// answer for each call, and the same error for each misuse.
    #[test]
    fn both_ways_out_are_the_same(
      dynamic in any::<bool>(),
      steps in proptest::collection::vec(
        (prop::bool::weighted(0.7), step()),
        1..=(if cfg!(miri) { 5 } else { 12 }),
      ),
    ) {
      let answers = run::<Server>(
        dynamic,
        &steps,
        |side, id, step| {
          let Step::Head { last, .. } = step else {
            panic!("a head");
          };
          let fields = head_fields(true, step);
          let (c, fields) = (&mut side.connection, Given(&fields));
          match side.way {
            Way::Ring => c.send_response(id, &fields, *last),
            Way::Driver => {
              let (octets, _) = side.wire.entry(id.get()).or_default();
              c.send_response_into(id, &fields, *last, octets)
            }
          }
        },
        |s| {
          see_request(s, REQUEST, "GET");
          see_request(s, NEXT, "HEAD");
        },
      );
      is_good(&answers);
      let _ = run::<Client>(
        dynamic,
        &steps,
        |side, id, step| {
          let fields = head_fields(false, step);
          let (c, fields) = (&mut side.connection, Given(&fields));
          match side.way {
            Way::Ring => c.open_request(id, &fields),
            Way::Driver => {
              let (octets, _) = side.wire.entry(id.get()).or_default();
              c.open_request_into(id, &fields, octets)
            }
          }
        },
        |_| {},
      );
    }
  }
}

/// A supplier that breaks off.
struct Broken;

impl Headers for Broken {
  fn for_each(&self, f: &mut dyn FnMut(crate::headers::HeaderField<'_>)) -> Result<(), Error> {
    f(crate::headers::HeaderField::new(":status", b"200"));
    Err(Error::GoingAway)
  }
}

#[test]
fn an_error_leaves_the_buffer_alone() {
  const BEFORE: &[u8] = b"what the driver has";
  // The peer takes field sections of up to 250 octets.
  const SMALL: [u8; 3] = [0x06, 0x40, 250];
  let long = "v".repeat(250);
  let long = [(":status", "200"), ("x-long", long.as_str())];
  let good = [(":status", "200")];
  for dynamic in [false, true] {
    let (limits, table): (_, &[u8]) = if dynamic {
      (encoding(), &TABLE)
    } else {
      (Limits::new(), &[])
    };
    let mut settings = SMALL.to_vec();
    settings.extend_from_slice(table);

    let request = |c: &mut Connection<Client, General>, id, fields: &[(&str, &str)], want| {
      let mut out = BEFORE.to_vec();
      let answer = c.open_request_into(id, fields, &mut out);
      assert_eq!(answer, Err(want));
      assert_eq!(out, BEFORE, "{answer:?}");
    };
    let mut c = Connection::<Client, General>::new(limits);
    request(&mut c, REQUEST, &GET_REQUEST, Error::Closed);
    let _ = start_and_open_setup(&mut c, 2);
    // Only the peer's SETTINGS can allow this one.
    request(&mut c, REQUEST, &CONNECT_REQUEST, Error::WouldBlock);
    let mut c = started::<Client>(limits, &settings);
    request(&mut c, StreamId::new(1), &GET_REQUEST, NOT_THIS_ID);
    request(&mut c, REQUEST, &[(":method", "GET")], MALFORMED);
    let mut large = GET_REQUEST.to_vec();
    large.push(long[1]);
    request(&mut c, REQUEST, &large, Error::FieldSectionTooLarge);
    request(
      &mut c,
      REQUEST,
      &CONNECT_REQUEST,
      Error::ExtendedConnectUnsupported,
    );
    assert!(c.stream_is_gone(REQUEST), "nothing is registered");
    let mut out = BEFORE.to_vec();
    assert_eq!(
      c.open_request_into(REQUEST, &Broken, &mut out),
      Err(Error::GoingAway)
    );
    assert_eq!(out, BEFORE);
    assert_eq!(
      c.open_request_into(REQUEST, &GET_REQUEST[..], &mut out),
      Ok(())
    );
    assert!(out.starts_with(BEFORE) && out.len() > BEFORE.len());
    request(&mut c, REQUEST, &GET_REQUEST, NOT_THIS_ID);
    let _ = c.goaway();
    request(&mut c, NEXT, &GET_REQUEST, Error::GoingAway);

    let answer = |s: &mut Connection<Server, General>, id, fields: &[(&str, &str)], last, want| {
      let mut out = BEFORE.to_vec();
      let answer = s.send_response_into(id, fields, last, &mut out);
      assert_eq!(answer, Err(want));
      assert_eq!(out, BEFORE, "{answer:?}");
    };
    let mut s = answering(limits, &settings, "GET");
    answer(&mut s, NEXT, &good, true, Error::Closed);
    let _ = s.provide_stream(StreamRole::Request, NEXT);
    answer(&mut s, NEXT, &good, true, Error::WouldBlock);
    answer(&mut s, REQUEST, &good, false, MALFORMED);
    answer(&mut s, REQUEST, &[("x-check", "ok")], true, MALFORMED);
    answer(&mut s, REQUEST, &long, true, Error::FieldSectionTooLarge);
    let trailers = |s: &mut Connection<Server, General>, fields: &[(&str, &str)], want| {
      let mut out = BEFORE.to_vec();
      let answer = s.send_trailers_into(REQUEST, fields, &mut out);
      assert_eq!(answer, Err(want));
      assert_eq!(out, BEFORE, "{answer:?}");
    };
    trailers(&mut s, &[("x-check", "ok")], UNEXPECTED);
    let mut out = Vec::new();
    assert_eq!(
      s.send_response_into(REQUEST, &good[..], true, &mut out),
      Ok(())
    );
    answer(&mut s, REQUEST, &good, true, UNEXPECTED);
    trailers(&mut s, &good, MALFORMED);
    trailers(&mut s, &long[1..], Error::FieldSectionTooLarge);
    // Nothing of what failed counts: the whole message still goes out.
    assert_eq!(
      s.send_trailers_into(REQUEST, &[("x-check", "ok")][..], &mut out),
      Ok(())
    );
    trailers(&mut s, &[("x-check", "ok")], UNEXPECTED);
    assert!(s.start_data(REQUEST, 0, true).is_ok());
    trailers(&mut s, &[("x-check", "ok")], UNEXPECTED);
  }
}

#[test]
fn large_heads_go_out() {
  let cookies = "c".repeat(60 * 1024);
  let mut request = GET_REQUEST.to_vec();
  request.push(("cookie", &cookies));
  let size: usize = request
    .iter()
    .map(|(name, value)| name.len() + value.len() + 32)
    .sum();
  for dynamic in [false, true] {
    // A peer that allows exactly this much, and one that allows one octet less.
    for allowed in [size, size - 1] {
      let mut settings = std::vec![0x06, 0x80];
      settings.extend_from_slice(
        (allowed as u32)
          .to_be_bytes()
          .get(1..)
          .expect("three octets"),
      );
      if dynamic {
        settings.extend_from_slice(&TABLE);
      }
      let limits = if dynamic { encoding() } else { Limits::new() };
      let mut c = started::<Client>(limits, &settings);
      // It does not fit into the ring.
      assert_eq!(
        c.open_request(REQUEST, &request[..]),
        Err(Error::FieldSectionTooLarge)
      );
      let mut out = Vec::new();
      let answer = c.open_request_into(REQUEST, &request[..], &mut out);
      if allowed < size {
        assert_eq!(answer, Err(Error::FieldSectionTooLarge));
        assert!(out.is_empty());
        continue;
      }
      assert_eq!(answer, Ok(()));
      let mut s = started::<Server>(Limits::new().with_qpack(4096, 4, 0), &[]);
      let _ = s.provide_stream(StreamRole::Request, REQUEST);
      for (kind, octets) in sent(&mut c) {
        assert_eq!(kind, StreamKind::Existing(StreamId::new(6)), "our encoder");
        assert_eq!(
          read(&mut s, peer_encoder::<Server>(), &octets),
          Ok((Vec::new(), octets.len()))
        );
      }
      assert_eq!(
        read(&mut s, REQUEST, &out),
        Ok((std::vec![Got::Request(owned(&request))], out.len()))
      );
    }
  }
}

#[test]
fn a_frame_header_is_as_short_as_it_can_be() {
  // The section goes behind three octets, and is moved if the length takes fewer or more.
  for value in [
    0, 1, 40, 60, 61, 62, 63, 16_300, 16_383, 16_384, 16_385, 20_000,
  ] {
    let mut s = answering(Limits::new(), &[], "GET");
    let value = "v".repeat(value);
    let fields = [(":status", "200"), ("x-fill", value.as_str())];
    let mut out = b"before".to_vec();
    assert_eq!(
      s.send_response_into(REQUEST, &fields[..], true, &mut out),
      Ok(())
    );
    let frame = out.strip_prefix(b"before").expect("what was there stays");
    let (header, head) = crate::frame::decode_header(frame).expect("a frame header");
    assert_eq!(head.kind(), crate::frame::FrameKind::Headers);
    let len = usize::try_from(head.length()).expect("a small frame");
    assert_eq!(header + len, frame.len());
    let shortest = match len {
      0..=63 => 2,
      64..=16_383 => 3,
      _ => 5,
    };
    assert_eq!(header, shortest, "{len} octets");
    let mut c = started::<Client>(Limits::new(), &[]);
    c.open_request(REQUEST, &GET_REQUEST[..])
      .expect("a request");
    assert_eq!(
      read(&mut c, REQUEST, frame),
      Ok((std::vec![Got::Response(owned(&fields))], frame.len()))
    );
  }
}

#[test]
fn a_data_frame_has_its_header() {
  let cases: [(usize, &[u8]); 7] = [
    (1, &[0x00, 0x01]),
    (63, &[0x00, 0x3f]),
    (64, &[0x00, 0x40, 0x40]),
    (16_383, &[0x00, 0x7f, 0xff]),
    (16_384, &[0x00, 0x80, 0x00, 0x40, 0x00]),
    (0x3fff_ffff, &[0x00, 0xbf, 0xff, 0xff, 0xff]),
    (0x4000_0000, &[0x00, 0xc0, 0, 0, 0, 0x40, 0, 0, 0]),
  ];
  for (len, header) in cases {
    let mut s = answering(Limits::new(), &[], "GET");
    let mut out = Vec::new();
    s.send_response_into(REQUEST, &RESPONSE[..], true, &mut out)
      .expect("an answer");
    let start = s.start_data(REQUEST, len, false).expect("a body");
    assert_eq!(start.header(), header);
    assert_eq!((start.len(), start.is_empty()), (len, false));
    assert!(!start.end_stream());
  }
  // Nothing at all.
  let mut s = answering(Limits::new(), &[], "GET");
  let nothing = s.start_data(REQUEST, 0, false).expect("nothing is asked");
  assert!(nothing.is_empty() && !nothing.end_stream() && nothing.header().is_empty());
  assert_eq!(s.start_data(REQUEST, 1, false), Err(UNEXPECTED), "no head");
  assert_eq!(s.start_data(NEXT, 0, false), Err(Error::Closed));
}

#[test]
fn the_length_is_kept() {
  let head = |method: &str, status: &str, length: Option<&str>| {
    let mut s = answering(Limits::new(), &[], method);
    let mut fields = std::vec![(":status", status)];
    fields.extend(length.map(|length| ("content-length", length)));
    let mut out = Vec::new();
    s.send_response_into(REQUEST, &fields[..], true, &mut out)
      .expect("an answer");
    s
  };
  // Ten octets, in one piece and in many; with the end on the last, and behind it.
  for pieces in [&[10usize][..], &[1, 2, 3, 4], &[9, 1]] {
    for end_apart in [false, true] {
      let mut s = head("GET", "200", Some("10"));
      let (last, before) = pieces.split_last().expect("a piece");
      assert_eq!(s.start_data(REQUEST, 9, true), Err(MALFORMED), "too short");
      for piece in before {
        assert!(s.start_data(REQUEST, *piece, false).is_ok());
        assert_eq!(s.start_data(REQUEST, 0, true), Err(MALFORMED), "too short");
      }
      assert_eq!(s.start_data(REQUEST, last + 1, true), Err(MALFORMED));
      assert_eq!(s.start_data(REQUEST, last + 1, false), Err(MALFORMED));
      if end_apart {
        assert!(s.start_data(REQUEST, *last, false).is_ok());
        assert_eq!(s.start_data(REQUEST, 1, false), Err(MALFORMED));
        assert!(s.start_data(REQUEST, 0, true).is_ok());
      } else {
        assert!(s.start_data(REQUEST, *last, true).is_ok());
      }
      assert_eq!(s.start_data(REQUEST, 0, true), Err(UNEXPECTED), "once");
      assert_eq!(s.start_data(REQUEST, 1, false), Err(UNEXPECTED));
      assert_eq!(sent(&mut s), Vec::new(), "the driver sends it all");
    }
  }
  // Answers that have no body, whatever their length says.
  for (method, status) in [("HEAD", "200"), ("GET", "204"), ("GET", "304")] {
    let mut s = head(method, status, (status != "204").then_some("10"));
    assert_eq!(s.start_data(REQUEST, 1, false), Err(MALFORMED));
    assert_eq!(s.start_data(REQUEST, 1, true), Err(MALFORMED));
    assert!(s.start_data(REQUEST, 0, true).is_ok(), "{method} {status}");
  }
  // After trailers there is only the end.
  let mut s = head("GET", "200", None);
  assert!(s.start_data(REQUEST, 3, false).is_ok());
  let mut out = Vec::new();
  assert_eq!(
    s.send_trailers_into(REQUEST, &[("x-check", "ok")][..], &mut out),
    Ok(())
  );
  assert_eq!(s.start_data(REQUEST, 1, false), Err(UNEXPECTED));
  assert_eq!(s.start_data(REQUEST, 1, true), Err(UNEXPECTED));
  assert!(s.start_data(REQUEST, 0, true).is_ok());
}

#[test]
fn the_end_forgets_a_stream_whose_peer_has_ended() {
  for ends_first in [false, true] {
    let mut s = answering(Limits::new(), &[], "GET");
    if ends_first {
      assert_eq!(s.handle_stream_fin(REQUEST), Ok(()));
    }
    let mut out = Vec::new();
    s.send_response_into(REQUEST, &RESPONSE[..], true, &mut out)
      .expect("an answer");
    assert!(s.start_data(REQUEST, 5, true).is_ok());
    assert_eq!(s.stream_is_gone(REQUEST), ends_first);
    if !ends_first {
      assert_eq!(s.handle_stream_fin(REQUEST), Ok(()));
      assert!(s.stream_is_gone(REQUEST));
    }
    assert_eq!(s.start_data(REQUEST, 0, true), Err(Error::Closed));
  }
}

#[test]
fn the_ring_goes_first() {
  let mut s = answering(Limits::new(), &[], "GET");
  see_request(&mut s, NEXT, "GET");
  let mut out = Vec::new();
  s.send_response(REQUEST, &RESPONSE[..], true)
    .expect("through the ring");
  // Nothing of the stream may overtake its head.
  assert_eq!(s.start_data(REQUEST, 5, false), Err(Error::WouldBlock));
  assert_eq!(s.start_data(REQUEST, 0, true), Err(Error::WouldBlock));
  assert_eq!(
    s.send_trailers_into(REQUEST, &[("x-check", "ok")][..], &mut out),
    Err(Error::WouldBlock)
  );
  // Another stream does not wait for it.
  assert_eq!(
    s.send_response_into(NEXT, &RESPONSE[..], true, &mut out),
    Ok(())
  );
  assert!(s.start_data(NEXT, 5, true).is_ok());
  // Lent out is not sent yet, and neither is a part.
  let len = s.poll_transmit().expect("the head").bytes().len();
  assert_eq!(s.start_data(REQUEST, 5, false), Err(Error::WouldBlock));
  s.consume_transmit(len - 1);
  assert_eq!(s.start_data(REQUEST, 5, false), Err(Error::WouldBlock));
  assert_eq!(s.poll_transmit().expect("the rest").bytes().len(), 1);
  s.consume_transmit(1);
  assert!(s.start_data(REQUEST, 5, false).is_ok(), "now it is out");
  // An interim answer in the ring holds the final one back.
  let mut s = answering(Limits::new(), &[], "GET");
  s.send_response(REQUEST, &[(":status", "103")][..], false)
    .expect("an interim answer");
  let answer = |s: &mut Connection<Server, General>| {
    s.send_response_into(REQUEST, &RESPONSE[..], true, &mut Vec::new())
  };
  assert_eq!(answer(&mut s), Err(Error::WouldBlock));
  drain_transmits(&mut s);
  assert_eq!(answer(&mut s), Ok(()));
}

#[test]
fn a_tunnel_gives_the_header_alone() {
  let mut h = Harness::<Tunnel>::new();
  h.run_until_established();
  let id = h.request_id.expect("the tunnel's stream");
  let c = &mut h.client.conn;
  let headers: [(usize, &[u8]); 3] = [
    (0, &[]),
    (5, &[0x00, 0x05]),
    (70_000, &[0x00, 0x80, 0x01, 0x11, 0x70]),
  ];
  for (len, header) in headers {
    let start = c.start_data(len).expect("an open tunnel");
    assert_eq!(
      (start.header(), start.len(), start.end_stream()),
      (header, len, false)
    );
    assert!(c.poll_transmit().is_none(), "the caller sends it");
  }
  // What waits in the ring goes first, to the last octet.
  fill_ring(c, id);
  for len in [0, 5] {
    assert_eq!(c.start_data(len), Err(Error::WouldBlock));
  }
  drain_transmits(c);
  assert!(c.start_data(5).is_ok());
  c.close();
  assert_eq!(c.start_data(5), Err(Error::Closed));
}

#[test]
fn a_section_handed_out_is_sent() {
  // A table for two of these entries: 32 octets and 18 for each.
  let limits = Limits::new().with_qpack(0, 0, 100);
  let settings = [0x01, 0x40, 100, 0x07, 0x04];
  let entry = |name: &'static str| {
    let mut request = GET_REQUEST.to_vec();
    request.push((name, "0123456789"));
    request
  };
  for acknowledged in [true, false] {
    let mut c = started::<Client>(limits, &settings);
    let mut s = started::<Server>(Limits::new().with_qpack(100, 4, 0), &[]);
    let carry = |c: &mut Connection<Client, General>, s: &mut Connection<Server, General>| {
      for (_, octets) in sent(c) {
        assert_eq!(
          read(s, peer_encoder::<Server>(), &octets),
          Ok((Vec::new(), octets.len()))
        );
      }
    };
    let inserts = |c: &Connection<Client, General>| {
      c.qpack_encoder_table()
        .expect("a dynamic table")
        .insert_count()
    };
    let mut out = Vec::new();
    for (n, name) in ["x-name-0", "x-name-1"].into_iter().enumerate() {
      let id = StreamId::new(4 * n as u64);
      assert_eq!(c.open_request_into(id, &entry(name)[..], &mut out), Ok(()));
      let _ = s.provide_stream(StreamRole::Request, id);
      carry(&mut c, &mut s);
      if acknowledged {
        assert_eq!(
          read(&mut s, id, &out),
          Ok((std::vec![Got::Request(owned(&entry(name)))], out.len()))
        );
      } else {
        s.reset_stream(id, 7);
      }
      out.clear();
    }
    assert_eq!(inserts(&c), 2);
    // The table is full of entries that sections on their way refer to.
    let third = StreamId::new(8);
    assert_eq!(
      c.open_request_into(third, &entry("x-name-2")[..], &mut out),
      Ok(())
    );
    assert_eq!(inserts(&c), 2, "nothing can be evicted");
    let answers: Vec<_> = sent(&mut s)
      .into_iter()
      .filter(|(kind, _)| *kind == StreamKind::Existing(StreamId::new(11)))
      .collect();
    assert!(!answers.is_empty());
    // The type of the stream, and what the server's decoder says.
    let mut decoder = std::vec![0x03];
    for (_, octets) in answers {
      decoder.extend_from_slice(&octets);
    }
    assert_eq!(
      read(&mut c, StreamId::new(11), &decoder),
      Ok((Vec::new(), decoder.len())),
      "acknowledged={acknowledged}"
    );
    assert_eq!(
      c.open_request_into(StreamId::new(12), &entry("x-name-3")[..], &mut out),
      Ok(())
    );
    assert_eq!(inserts(&c), 3, "the entries are free");
    assert!(!c.is_failed() && !s.is_failed());
  }
}

#[test]
fn a_pushed_answer_can_go_out_this_way() {
  let (mut c, mut s) = setup_general_pair_for_push();
  c.set_max_push_id(4).expect("push is on");
  c.open_request(REQUEST, &GET_REQUEST[..])
    .expect("a request");
  for (kind, octets) in sent(&mut c) {
    let StreamKind::Existing(id) = kind else {
      panic!("no stream is opened here");
    };
    if id == REQUEST {
      let _ = s.provide_stream(StreamRole::Request, id);
    }
    read(&mut s, id, &octets).expect("a good stream");
  }
  s.send_push_promise(REQUEST, 0, PUSH_PROMISE_GET)
    .expect("a promise");
  let push = StreamId::new(15);
  s.open_push_stream(push, 0).expect("a push stream");
  let mut stream = Vec::new();
  let fields = [(":status", "200"), ("content-length", "4")];
  assert_eq!(
    s.send_response_into(push, &fields[..], true, &mut stream),
    Err(Error::WouldBlock),
    "the stream's first octets wait in the ring"
  );
  let mut promise = Vec::new();
  for (kind, octets) in sent(&mut s) {
    if kind == StreamKind::Existing(push) {
      stream.extend_from_slice(&octets);
    } else {
      promise.extend_from_slice(&octets);
    }
  }
  assert_eq!(
    s.send_response_into(push, &fields[..], true, &mut stream),
    Ok(())
  );
  let start = s.start_data(push, 4, true).expect("the body");
  stream.extend_from_slice(start.header());
  stream.extend_from_slice(b"push");
  assert!(s.stream_is_gone(push));
  assert_eq!(s.push_id_of(push), None);
  assert_eq!(
    read(&mut c, REQUEST, &promise),
    Ok((
      std::vec![Got::Promise(0, owned(PUSH_PROMISE_GET))],
      promise.len()
    ))
  );
  assert_eq!(
    read(&mut c, push, &stream),
    Ok((
      std::vec![Got::Response(owned(&fields)), Got::Data(b"push".to_vec())],
      stream.len()
    ))
  );
  assert_eq!(c.handle_stream_fin(push), Ok(()));
}
