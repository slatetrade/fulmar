//! `Connection::start_data`: a `DATA` frame whose payload the caller sends itself.
#![cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]

use h2_proto::{
  CLIENT_CONNECTION_PREFACE, Client, Connection, Error, Limits, Role, Server, StreamId,
  frame::{
    SETTING_INITIAL_WINDOW_SIZE, Setting, encode_data, encode_headers, encode_settings_ack,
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
    into.extend_from_slice(tx.bytes());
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

// Without octets and without END_STREAM there is no frame to begin.
#[test]
fn an_empty_frame_has_to_end_the_stream() {
  let mut conn = client(0, None);
  let stream = conn.stream(sid(1));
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
  // A length of 0 without END_STREAM is no frame. It has a test of its own.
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

/// What RFC 9113 lets a sender do on one stream, in plain numbers.
#[derive(Debug, Clone, PartialEq)]
struct Model {
  connection: usize,
  stream: usize,
  /// `content-length`, and the octets that are out.
  declared: Option<usize>,
  sent: usize,
  ended: bool,
}

impl Model {
  /// How many of `len` octets go into the next frame, and whether it ends the
  /// stream. `None` for the errors that depend on the state of the stream.
  fn send(&mut self, len: usize, end: bool) -> Result<(usize, bool), Option<Error>> {
    if self.ended {
      return Err(None);
    }
    let most = self.connection.min(self.stream).min(16_384);
    if len > 0 && most == 0 {
      return Err(Some(Error::FlowControlBlocked));
    }
    let taken = len.min(most);
    let ends = end && taken == len;
    let sent = self.sent + taken;
    if let Some(declared) = self.declared
      && (sent > declared || (ends && sent != declared))
    {
      return Err(None);
    }
    self.connection -= taken;
    self.stream -= taken;
    self.sent = sent;
    self.ended = ends;
    Ok((taken, ends))
  }
}

/// Runs `steps` on stream 1 of `conn`, beside the model.
fn agree<Ro: Role>(
  mut conn: Connection<Ro>,
  stream_window: u32,
  declared: Option<usize>,
  steps: &[Step],
) -> Result<(), TestCaseError> {
  let mut model = Model {
    connection: 65_535,
    stream: stream_window as usize,
    declared,
    sent: 0,
    ended: false,
  };
  let payload = payload();
  let mut frame = vec![0u8; 9 + 16_384];
  for step in steps {
    let (id, octets) = match *step {
      Step::Send(len, end) => {
        match (conn.start_data(sid(1), len, end), model.send(len, end)) {
          (Ok(start), Ok((taken, ends))) => {
            prop_assert_eq!((start.len(), start.end_stream()), (taken, ends));
            // The header is the one that the codec writes.
            encode_data(sid(1), &payload[..taken], ends, &mut frame).expect("DATA");
            prop_assert_eq!(start.header(), &frame[..9]);
          }
          (Err(error), Err(Some(expected))) => prop_assert_eq!(error, expected),
          (Err(error), Err(None)) => {
            prop_assert!(matches!(error, Error::InvalidState(_) | Error::Closed));
          }
          (got, expected) => {
            let difference = format!("{got:?}, and not {expected:?}");
            return Err(TestCaseError::fail(difference));
          }
        }
        prop_assert!(conn.poll_transmit().is_none());
        prop_assert_eq!(conn.conn_send_window(), model.connection as i64);
        if !model.ended {
          let window = conn.stream(sid(1)).map(|stream| stream.send_window());
          prop_assert_eq!(window, Some(model.stream as i64));
        }
        continue;
      }
      Step::ConnectionCredit(octets) => {
        model.connection += octets as usize;
        (StreamId::ZERO, octets)
      }
      Step::StreamCredit(octets) => {
        model.stream += octets as usize;
        (sid(1), octets)
      }
    };
    let mut update = [0u8; 13];
    let n = encode_window_update(id, octets, &mut update).expect("WINDOW_UPDATE");
    prop_assert_eq!(conn.handle_bytes(&update[..n], |_| {}), Ok(n));
  }
  prop_assert_eq!(conn.fatal_error(), None);
  Ok(())
}

proptest! {
  #![proptest_config(ProptestConfig {
    cases: if cfg!(miri) { 4 } else { 512 },
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  // Every frame is as long as the windows and the peer's largest frame allow,
  // no longer than the message declares, and an error changes nothing.
  #[test]
  fn start_data_does_what_the_windows_allow(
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
      agree(client(stream_window, length), stream_window, length, &steps)?;
    } else {
      agree(server(stream_window, length), stream_window, length, &steps)?;
    }
  }
}
