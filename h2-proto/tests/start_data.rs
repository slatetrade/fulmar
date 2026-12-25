//! `Connection::start_data`: a `DATA` frame whose payload the caller sends itself.
#![cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, Connection, Error, Limits, Role, Server, StreamId,
  frame::{
    SETTING_INITIAL_WINDOW_SIZE, Setting, encode_headers, encode_settings_ack,
    encode_settings_params, encode_window_update,
  },
};
use proptest::{prelude::*, test_runner::TestCaseError};

/// The longest payload that is asked for, and octets that tell their place.
const LONGEST: usize = 40_000;

fn payload() -> Vec<u8> {
  (0..LONGEST).map(|i| (i % 251) as u8).collect()
}

fn sid(id: u32) -> StreamId {
  StreamId::new(id).expect("stream id")
}

/// SETTINGS with this window for every stream, and the answer to ours.
fn peer_settings(stream_window: u32) -> Vec<u8> {
  let mut buf = [0u8; 32];
  let window = Setting::new(SETTING_INITIAL_WINDOW_SIZE, stream_window);
  let n = encode_settings_params(&[window], &mut buf).expect("SETTINGS");
  let mut out = buf[..n].to_vec();
  let n = encode_settings_ack(&mut buf).expect("ACK");
  out.extend_from_slice(&buf[..n]);
  out
}

/// Takes everything that `conn` has queued.
fn drain<Ro: Role>(conn: &mut Connection<Ro>, into: &mut Vec<u8>) {
  while let Some(tx) = conn.poll_transmit() {
    let len = tx.len();
    for segment in tx.segments() {
      into.extend_from_slice(segment);
    }
    conn.consume_transmit(len).expect("consume_transmit");
  }
}

/// A client whose POST on stream 1 is out, against a peer with this window for
/// a stream and 65,535 octets for the connection.
fn client(stream_window: u32, content_length: Option<usize>) -> Connection<Client> {
  let mut conn = Connection::<Client>::new(Limits::for_client());
  conn.start().expect("start");
  let settings = peer_settings(stream_window);
  assert_eq!(conn.handle_bytes(&settings, |_| {}), Ok(settings.len()));
  let length = content_length.map(|n| n.to_string());
  let mut head = vec![
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "start.example"),
    (":path", "/"),
  ];
  if let Some(length) = &length {
    head.push(("content-length", length));
  }
  assert_eq!(conn.send_request(&head.as_slice(), false), Ok(sid(1)));
  drain(&mut conn, &mut Vec::new());
  conn
}

/// A server that has answered a GET on stream 1 with a 200, against the same
/// peer.
fn server(stream_window: u32, content_length: Option<usize>) -> Connection<Server> {
  let mut conn = Connection::<Server>::new(Limits::for_server());
  conn.start().expect("start");
  let mut input = CLIENT_CONNECTION_PREFACE.to_vec();
  input.extend_from_slice(&peer_settings(stream_window));
  let mut buf = [0u8; 32];
  let n = encode_headers(sid(1), &[0x82, 0x87, 0x84], true, true, None, &mut buf).expect("GET");
  input.extend_from_slice(&buf[..n]);
  assert_eq!(conn.handle_bytes(&input, |_| {}), Ok(input.len()));
  let length = content_length.map(|n| n.to_string());
  let mut head = vec![(":status", "200")];
  if let Some(length) = &length {
    head.push(("content-length", length));
  }
  conn
    .send_response(sid(1), &head.as_slice(), false)
    .expect("200");
  drain(&mut conn, &mut Vec::new());
  conn
}

#[test]
fn started_frames_have_these_octets() {
  let mut conn = client(20_000, None);
  // Asked for: octets and END_STREAM. Then the header, and what was granted.
  for (len, end, header, granted, ends) in [
    (5, false, [0, 0, 5, 0, 0, 0, 0, 0, 1], 5, false),
    // Cut to the peer's largest frame, 16,384 octets.
    (40_000, true, [0, 0x40, 0, 0, 0, 0, 0, 0, 1], 16_384, false),
    // Cut to what is left of the stream's window, 3,611 octets.
    (
      10_000,
      true,
      [0, 0x0e, 0x1b, 0, 0, 0, 0, 0, 1],
      3_611,
      false,
    ),
    // The end needs no window.
    (0, true, [0, 0, 0, 0, 1, 0, 0, 0, 1], 0, true),
  ] {
    let start = conn.start_data(sid(1), len, end).expect("start_data");
    assert_eq!(start.header(), header, "{len} {end}");
    assert_eq!(start.len(), granted);
    assert_eq!(start.is_empty(), granted == 0);
    assert_eq!(start.end_stream(), ends);
    assert!(conn.poll_transmit().is_none(), "the core sends none of it");
  }
  assert!(matches!(
    conn.start_data(sid(1), 1, false),
    Err(Error::InvalidState(_))
  ));

  let get = [
    (":method", "POST"),
    (":scheme", "https"),
    (":authority", "start.example"),
    (":path", "/next"),
  ];
  assert_eq!(conn.send_request(&get, false), Ok(sid(3)));
  drain(&mut conn, &mut Vec::new());
  let start = conn.start_data(sid(3), 100, true).expect("start_data");
  assert_eq!(start.header(), [0, 0, 100, 0, 1, 0, 0, 0, 3]);
  assert_eq!((start.len(), start.end_stream()), (100, true));
}

// `send_data` finds nothing to do here, and says so. `start_data` was asked for
// a frame, and there is none to begin.
#[test]
fn an_empty_frame_has_to_end_the_stream() {
  let mut conn = client(0, None);
  let stream = conn.stream(sid(1));
  assert_eq!(conn.send_data(sid(1), b"", false), Ok(0));
  assert!(matches!(
    conn.start_data(sid(1), 0, false),
    Err(Error::InvalidState(_))
  ));
  assert_eq!(conn.stream(sid(1)), stream);
  assert_eq!(
    conn.start_data(sid(1), 1, false),
    Err(Error::FlowControlBlocked)
  );
  let start = conn.start_data(sid(1), 0, true).expect("END_STREAM");
  assert!(start.is_empty() && start.end_stream());
}

#[derive(Debug, Copy, Clone)]
enum Step {
  /// Send so many octets, and end the stream with them or not.
  Send(usize, bool),
  /// The peer raises the window of the connection.
  ConnectionCredit(u32),
  /// The peer raises the window of the stream.
  StreamCredit(u32),
}

/// What `content-length` says.
#[derive(Debug, Copy, Clone)]
enum Length {
  Unsaid,
  /// What the steps want to send, if every window lets them.
  Right,
  Any(usize),
}

impl Length {
  fn value(self, steps: &[Step]) -> Option<usize> {
    match self {
      Self::Unsaid => None,
      Self::Any(length) => Some(length),
      Self::Right => {
        let mut total = 0usize;
        for step in steps {
          if let Step::Send(len, end) = *step {
            total += len;
            if end {
              break;
            }
          }
        }
        Some(total)
      }
    }
  }
}

fn steps() -> impl Strategy<Value = Vec<Step>> {
  // A length of 0 without END_STREAM is the one case in which the two calls
  // differ. It has a test of its own.
  let send = prop_oneof![
    (1..=200usize, prop::bool::weighted(0.2)),
    (1..=LONGEST, prop::bool::weighted(0.2)),
    (Just(0usize), Just(true)),
  ]
  .prop_map(|(len, end)| Step::Send(len, end));
  let step = prop_oneof![
    4 => send,
    1 => (1..=60_000u32).prop_map(Step::ConnectionCredit),
    1 => (1..=60_000u32).prop_map(Step::StreamCredit),
  ];
  prop::collection::vec(step, 1..=12)
}

/// Runs `steps` over two connections in the same state. One is given the
/// payload, and the other gives its headers away.
fn agree<Ro: Role>(
  mut copies: Connection<Ro>,
  mut lends: Connection<Ro>,
  steps: &[Step],
) -> Result<(), TestCaseError> {
  let payload = payload();
  let mut copied = Vec::new();
  let mut lent = Vec::new();
  for step in steps {
    let credit = match *step {
      Step::Send(len, end) => {
        let a = copies.send_data(sid(1), &payload[..len], end);
        drain(&mut copies, &mut copied);
        let b = lends.start_data(sid(1), len, end).map(|start| {
          lent.extend_from_slice(start.header());
          lent.extend_from_slice(&payload[..start.len()]);
          start.len()
        });
        prop_assert_eq!(a, b);
        prop_assert!(lends.poll_transmit().is_none());
        None
      }
      Step::ConnectionCredit(octets) => Some((StreamId::ZERO, octets)),
      Step::StreamCredit(octets) => Some((sid(1), octets)),
    };
    if let Some((id, octets)) = credit {
      let mut frame = [0u8; 13];
      let n = encode_window_update(id, octets, &mut frame).expect("WINDOW_UPDATE");
      prop_assert_eq!(copies.handle_bytes(&frame[..n], |_| {}), Ok(n));
      prop_assert_eq!(lends.handle_bytes(&frame[..n], |_| {}), Ok(n));
    }
    prop_assert_eq!(copies.conn_send_window(), lends.conn_send_window());
    prop_assert_eq!(copies.stream(sid(1)), lends.stream(sid(1)));
    prop_assert_eq!(copies.active_local_streams(), lends.active_local_streams());
    prop_assert_eq!(copies.active_peer_streams(), lends.active_peer_streams());
    prop_assert_eq!(copies.fatal_error(), lends.fatal_error());
  }
  prop_assert!(copied == lent, "the octets on the wire differ");
  Ok(())
}

proptest! {
  #![proptest_config(ProptestConfig {
    cases: if cfg!(miri) { 4 } else { 512 },
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  // The same calls with the payload and without it: the same frames, windows,
  // states and errors.
  #[test]
  fn start_data_and_send_data_agree(
    is_client in any::<bool>(),
    stream_window in prop_oneof![0..=300u32, 0..=100_000u32],
    length in prop_oneof![
      Just(Length::Unsaid),
      Just(Length::Right),
      (0..=LONGEST).prop_map(Length::Any),
    ],
    steps in steps(),
  ) {
    let length = length.value(&steps);
    if is_client {
      agree(client(stream_window, length), client(stream_window, length), &steps)?;
    } else {
      agree(server(stream_window, length), server(stream_window, length), &steps)?;
    }
  }
}
