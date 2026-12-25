//! `DATA` is lent as it arrives: no octet of a body is copied, wherever the
//! reads of the transport cut its frames.
#![cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, Connection, Event, InboundItem, Limits, Role, Server,
  StreamId,
  frame::{encode_data, encode_headers, encode_settings_ack, encode_settings_params},
};
use proptest::prelude::*;

const FRAME: usize = 16_384;

fn sid(id: u32) -> StreamId {
  StreamId::new(id).expect("stream id")
}

/// Takes everything that `conn` has queued.
fn drain<Ro: Role>(conn: &mut Connection<Ro>) -> Vec<u8> {
  let mut out = Vec::new();
  while let Some(tx) = conn.poll_transmit() {
    let len = tx.len();
    for segment in tx.segments() {
      out.extend_from_slice(segment);
    }
    conn.consume_transmit(len).expect("consume_transmit");
  }
  out
}

fn settings() -> Vec<u8> {
  let mut buf = [0u8; 32];
  let n = encode_settings_params(&[], &mut buf).expect("SETTINGS");
  let mut out = buf[..n].to_vec();
  let n = encode_settings_ack(&mut buf).expect("ACK");
  out.extend_from_slice(&buf[..n]);
  out
}

/// A server that has read the heads of POSTs on streams 1 and 3.
fn server(limits: Limits) -> Connection<Server> {
  let mut conn = Connection::<Server>::new(limits);
  conn.start().expect("start");
  let mut input = CLIENT_CONNECTION_PREFACE.to_vec();
  input.extend_from_slice(&settings());
  let mut buf = [0u8; 32];
  for id in [1, 3] {
    let n = encode_headers(sid(id), &[0x83, 0x87, 0x84], false, true, None, &mut buf);
    input.extend_from_slice(&buf[..n.expect("POST")]);
  }
  assert_eq!(conn.handle_bytes(&input, |_| {}), Ok(input.len()));
  let _ = drain(&mut conn);
  while conn.poll_event().is_some() {}
  conn
}

/// A client that has read the head of a 200 on stream 1.
fn client(limits: Limits) -> Connection<Client> {
  let mut conn = Connection::<Client>::new(limits);
  conn.start().expect("start");
  let head = [
    (":method", "GET"),
    (":scheme", "https"),
    (":authority", "pieces.example"),
    (":path", "/"),
  ];
  assert_eq!(conn.send_request(&head, true), Ok(sid(1)));
  let mut input = settings();
  let mut buf = [0u8; 32];
  let n = encode_headers(sid(1), &[0x88], false, true, None, &mut buf).expect("200");
  input.extend_from_slice(&buf[..n]);
  assert_eq!(conn.handle_bytes(&input, |_| {}), Ok(input.len()));
  let _ = drain(&mut conn);
  while conn.poll_event().is_some() {}
  conn
}

/// Gives `input` to `conn` and hands each piece to `on_piece`. Returns how many
/// octets of payload were anywhere but in `input`.
fn read<Ro: Role>(
  conn: &mut Connection<Ro>,
  input: &[u8],
  mut on_piece: impl FnMut(StreamId, &[u8], bool),
) -> usize {
  let mut copied = 0usize;
  let taken = conn.handle_bytes(input, |item| {
    let InboundItem::Data(data) = item else {
      panic!("not DATA: {item:?}");
    };
    let payload = data.payload();
    if !std::ptr::eq(payload, &input[data.place()]) {
      copied += payload.len();
    }
    on_piece(data.stream_id(), payload, data.end_stream());
  });
  assert_eq!(taken, Ok(input.len()));
  copied
}

/// Reads the body `wire` in reads of `len` octets, releases each piece at once,
/// and returns how many octets were copied.
fn copied_in_reads_of<Ro: Role>(
  mut conn: Connection<Ro>,
  wire: &[u8],
  body: &[u8],
  len: usize,
) -> usize {
  let mut copied = 0usize;
  let mut at = 0usize;
  let mut ended = false;
  for input in wire.chunks(len) {
    let before = at;
    copied += read(&mut conn, input, |_, payload, end_stream| {
      assert!(payload == &body[at..at + payload.len()]);
      at += payload.len();
      ended |= end_stream;
    });
    conn
      .release_data(sid(1), (at - before) as u32)
      .expect("release_data");
    let _ = drain(&mut conn);
  }
  assert!(ended && at == body.len());
  copied
}

#[test]
fn a_megabyte_in_one_read_and_in_a_thousand_copies_no_octet() {
  let frames = if cfg!(miri) { 2 } else { 64 };
  let body: Vec<u8> = (0..frames * FRAME).map(|i| (i % 251) as u8).collect();
  let mut wire = vec![0u8; frames * (9 + FRAME)];
  for (i, (frame, payload)) in wire
    .chunks_mut(9 + FRAME)
    .zip(body.chunks(FRAME))
    .enumerate()
  {
    encode_data(sid(1), payload, i + 1 == frames, frame).expect("encode_data");
  }
  let window = body.len() as u32;
  for len in [wire.len(), FRAME, wire.len() / 1_000] {
    let limits = Limits::for_server().with_initial_window_size(window);
    let conn = server(limits.expect("window"));
    assert_eq!(copied_in_reads_of(conn, &wire, &body, len), 0, "{len}");
    let limits = Limits::for_client().with_initial_window_size(window);
    let conn = client(limits.expect("window"));
    assert_eq!(copied_in_reads_of(conn, &wire, &body, len), 0, "{len}");
  }
}

/// A `DATA` frame on one of two streams.
#[derive(Debug, Clone)]
struct Frame {
  second: bool,
  payload: Vec<u8>,
  pad: Option<u8>,
  end_stream: bool,
}

impl Frame {
  fn write(&self, out: &mut Vec<u8>) {
    let padding = self.pad.map_or(0, |pad| 1 + usize::from(pad));
    let len = (self.payload.len() + padding) as u32;
    let padded = if self.pad.is_some() { 0x08 } else { 0 };
    out.extend_from_slice(&len.to_be_bytes()[1..]);
    out.extend_from_slice(&[0, padded | u8::from(self.end_stream)]);
    out.extend_from_slice(&[0, 0, 0, if self.second { 3 } else { 1 }]);
    out.extend(self.pad);
    out.extend_from_slice(&self.payload);
    out.resize(out.len() + usize::from(self.pad.unwrap_or(0)), 0);
  }
}

fn frames() -> impl Strategy<Value = Vec<Frame>> {
  let frame = (
    any::<bool>(),
    prop::collection::vec(any::<u8>(), 0..=300),
    prop::option::of(any::<u8>()),
    prop::bool::weighted(0.1),
  )
    .prop_map(|(second, payload, pad, end_stream)| Frame {
      second,
      payload,
      pad,
      end_stream,
    });
  prop::collection::vec(frame, 1..=8)
}

/// What a server knows once the last frame is in.
#[derive(Debug, PartialEq)]
struct End {
  bodies: [(Vec<u8>, bool); 2],
  streams: [Option<h2_proto::StreamView>; 2],
  connection: (i64, u64, u64),
  events: Vec<Event>,
  wire: Vec<u8>,
}

/// Gives `wire` to a server in reads of these lengths, over and over.
fn run(wire: &[u8], reads: &[usize]) -> End {
  let mut conn = server(Limits::for_server());
  let mut bodies = [(Vec::new(), false), (Vec::new(), false)];
  let mut rest = wire;
  for &len in reads.iter().cycle() {
    if rest.is_empty() {
      break;
    }
    let (input, behind) = rest.split_at(len.min(rest.len()));
    rest = behind;
    let copied = read(&mut conn, input, |stream, payload, end_stream| {
      let (body, ended) = &mut bodies[usize::from(stream == sid(3))];
      assert!(!*ended && (end_stream || !payload.is_empty()));
      body.extend_from_slice(payload);
      *ended = end_stream;
    });
    assert_eq!(copied, 0);
  }
  let mut events = Vec::new();
  while let Some(event) = conn.poll_event() {
    events.push(event);
  }
  End {
    bodies,
    streams: [conn.stream(sid(1)), conn.stream(sid(3))],
    connection: (
      conn.conn_recv_window_available(),
      conn.conn_recv_window_unconsumed(),
      conn.conn_recv_window_pending_update(),
    ),
    events,
    wire: drain(&mut conn),
  }
}

proptest! {
  #![proptest_config(ProptestConfig {
    cases: if cfg!(miri) { 4 } else { 256 },
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  // Frames of two streams, also behind the end of one, which is an error of that
  // stream. Wherever the reads cut them, the server ends up in the same place.
  #[test]
  fn the_reads_do_not_matter(
    frames in frames(),
    reads in prop::collection::vec(1..=400usize, 1..=8),
  ) {
    // A second frame behind the end would end the connection.
    let mut wire = Vec::new();
    let mut left = [usize::MAX; 2];
    for frame in &frames {
      let left = &mut left[usize::from(frame.second)];
      if *left > 0 {
        frame.write(&mut wire);
        *left = if frame.end_stream && *left > 1 { 1 } else { *left - 1 };
      }
    }
    let whole = run(&wire, &[wire.len()]);
    let cut = run(&wire, &reads);
    prop_assert_eq!(&cut, &whole);
    let octets = run(&wire, &[1]);
    prop_assert_eq!(&octets, &whole);
  }
}
