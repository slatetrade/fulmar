use std::{vec, vec::Vec};

use proptest::prelude::*;

use super::*;
use crate::frame::{encode_continuation, encode_headers};

fn sid(n: u32) -> StreamId {
  StreamId::new(n).expect("stream id")
}

fn limits() -> Limits {
  Limits::for_client()
    .with_max_outbound_octets(1_000)
    .with_max_outbound_frames(4)
    .with_max_pending_control_frames(6)
}

fn offered(tx: &mut TxEngine) -> Vec<u8> {
  tx.poll_transmit()
    .map_or_else(Vec::new, |run| run.bytes().to_vec())
}

/// The frames of a header block, each encoded by itself.
fn framed(stream_id: StreamId, block: &[u8], max_frag: usize, end_stream: bool) -> Vec<u8> {
  let mut out = Vec::new();
  let mut frame = vec![0; FRAME_HEADER_LEN + max_frag];
  let pieces: Vec<&[u8]> = if block.is_empty() {
    vec![&[][..]]
  } else {
    block.chunks(max_frag).collect()
  };
  for (i, piece) in pieces.iter().enumerate() {
    let is_last = i + 1 == pieces.len();
    let n = if i == 0 {
      encode_headers(stream_id, piece, end_stream, is_last, None, &mut frame)
    } else {
      encode_continuation(stream_id, piece, is_last, &mut frame)
    };
    out.extend_from_slice(&frame[..n.expect("frame")]);
  }
  out
}

/// Puts `block` into the queue, after asking for `spare` octets more than it needs.
fn queue_head(
  tx: &mut TxEngine,
  stream_id: StreamId,
  block: &[u8],
  spare: usize,
  max_frag: usize,
  opens: bool,
  end_stream: bool,
) -> Result<(), Error> {
  let mut room = tx.begin_header_block(max_frag)?;
  let most = block.len() + spare;
  if most == 0 {
    tx.ask_room(FRAME_HEADER_LEN)?;
  }
  // In two halves, so that the queue may grow and move with the first one in it.
  let (first, second) = block.split_at(block.len() / 2);
  for (at, part, more) in [
    (0, first, first.len()),
    (first.len(), second, most - first.len()),
  ] {
    let out = tx.header_block_room(&mut room, at, more)?;
    if out.len() < more {
      return Err(tx.no_header_block_room(&room, most));
    }
    out[..part.len()].copy_from_slice(part);
  }
  tx.end_header_block(stream_id, block.len(), max_frag, opens, end_stream)
}

#[test]
fn a_header_block_is_framed_where_it_lies() {
  let block: Vec<u8> = (0..=255).cycle().take(1_000).collect();
  for max_frag in [1, 8, 9, 10, 99, 333, 500, 999, 1_000, 1_001] {
    for len in [0, 1, 2, 9, 10, 20, 332, 334, 999, 1_000] {
      for end_stream in [false, true] {
        let octets = framed_header_block_len(len, max_frag).expect("length");
        let mut tx = TxEngine::new_in(&limits().with_max_outbound_octets(octets.max(128)), Global);
        let block = &block[..len];
        queue_head(&mut tx, sid(1), block, 0, max_frag, true, end_stream).expect("head");
        let want = framed(sid(1), block, max_frag, end_stream);
        assert_eq!(want.len(), octets);
        assert!(
          offered(&mut tx) == want,
          "{len} octets in frames of {max_frag}"
        );
      }
    }
  }
}

/// Frames `block` in pieces of 20 octets at most, and begins a `DATA` frame of `data`
/// octets behind it.
fn framed_whole(
  tx: &mut TxEngine,
  stream_id: StreamId,
  block: &[u8],
  data: Option<usize>,
) -> Vec<u8> {
  let max_head = framed_header_block_len(block.len(), 20).expect("a length");
  tx.make_room_for_whole(max_head + FRAME_HEADER_LEN)
    .expect("memory");
  let memory = tx.memory();
  let mut room = tx.begin_header_block(20).expect("a place");
  let out = tx.header_block_room(&mut room, 0, block.len());
  out.expect("room")[..block.len()].copy_from_slice(block);
  let run = tx.frame_whole(stream_id, block.len(), 20, max_head, data);
  let run = run.expect("frames").to_vec();
  assert_eq!(tx.memory(), memory);

  let run_again = tx.frame_whole(stream_id, block.len(), 20, max_head - 1, data);
  assert!(matches!(run_again, Err(Error::InvalidState(_))));
  run
}

#[test]
fn a_whole_response_is_framed_where_its_head_lies() {
  let block: Vec<u8> = (0..=255).cycle().take(600).collect();
  for len in (0..=600).step_by(if cfg!(miri) { 23 } else { 1 }) {
    for data in [None, Some(1), Some(16_384)] {
      // A new queue for each, which has no memory yet.
      let mut tx = TxEngine::new_in(&limits(), Global);
      let mut want = framed(sid(5), &block[..len], 20, data.is_none());
      if let Some(octets) = data {
        let header = build_data_header(sid(5), octets, true);
        want.extend_from_slice(&header.expect("header"));
      }
      let run = framed_whole(&mut tx, sid(5), &block[..len], data);
      assert!(run == want, "{len} octets, and {data:?}");
      // It is not in the queue, whether it goes out or not.
      assert!(tx.is_empty());
      queue_head(&mut tx, sid(7), b"next", 0, 20, false, true).expect("head");
      assert_eq!(offered(&mut tx), framed(sid(7), b"next", 20, true));
    }
  }
}

#[test]
fn a_whole_response_pays_for_what_has_moved() {
  let left = [false, true].map(|is_whole| {
    let mut tx = TxEngine::new_in(&limits(), Global);
    queue_head(&mut tx, sid(1), &[1; 300], 0, 300, false, false).expect("head");
    for _ in 0..3 {
      let ack = tx.queue(Kind::PingAck, StreamId::ZERO, &[0; 17], b"");
      ack.expect("ACK");
    }
    assert_eq!(tx.moved_octets(), 3 * 309);
    tx.consume_transmit(309 + 3 * 17).expect("all of it");
    if is_whole {
      let run = framed_whole(&mut tx, sid(3), &[3; 100], Some(500));
      assert_eq!(run.len(), 145 + 9);
      tx.whole_has_gone(145);
    } else {
      queue_head(&mut tx, sid(3), &[3; 100], 0, 20, false, false).expect("head");
      tx.consume_transmit(145).expect("all of it");
    }
    tx.moved_octets()
  });
  assert_eq!(left, [3 * 309 - 309 - 3 * 17 - 145; 2]);
}

#[test]
fn what_was_offered_stays_in_front() {
  let zero = StreamId::ZERO;
  let mut tx = TxEngine::new_in(&limits(), Global);
  tx.queue(Kind::Own, zero, b"one", b"").expect("one");
  tx.queue(Kind::Own, zero, b"two", b"").expect("two");
  assert_eq!(offered(&mut tx), b"onetwo");
  // Behind all of the run, although it is urgent.
  tx.queue(Kind::PingAck, zero, b"!", b"").expect("ack");
  assert_eq!(offered(&mut tx), b"onetwo!");
  // Once the transport has said how much is gone, only a frame that has begun
  // stays in front.
  tx.consume_transmit(1).expect("o");
  tx.queue(Kind::PingAck, zero, b"?", b"").expect("ack");
  assert_eq!(offered(&mut tx), b"ne?two!");
  tx.consume_transmit(3).expect("ne?");
  tx.queue(Kind::PingAck, zero, b"#", b"").expect("ack");
  assert_eq!(offered(&mut tx), b"#two!");
  assert!(tx.consume_transmit(6).is_err());
  tx.consume_transmit(5).expect("the rest");
  assert!(tx.is_empty());
  assert!(tx.poll_transmit().is_none());
  assert!(tx.consume_transmit(1).is_err());
}

#[test]
fn a_queue_that_never_empties_reuses_its_memory() {
  // One frame always waits. The octets move to the front now and then, and the
  // memory does not grow with what has gone through.
  let mut tx = TxEngine::new_in(&limits(), Global);
  let mut next = 0u8;
  tx.queue(Kind::Own, StreamId::ZERO, &[next; 100], b"")
    .expect("first");
  for _ in 0..1_000 {
    let last = next;
    next = next.wrapping_add(1);
    tx.queue(Kind::Own, StreamId::ZERO, &[next; 100], b"")
      .expect("next");
    let run = offered(&mut tx);
    assert!(run[..100] == [last; 100] && run[100..] == [next; 100]);
    tx.consume_transmit(100).expect("last");
  }
  assert!(tx.memory() <= 2 * FIRST_OCTETS, "{}", tx.memory());
}

#[test]
fn small_control_frames_have_a_bound_of_their_own() {
  let zero = StreamId::ZERO;
  let mut tx = TxEngine::new_in(&limits().with_max_outbound_octets(1 << 16), Global);
  for _ in 0..MAX_QUEUED_CONTROL {
    tx.queue(Kind::Own, zero, &[0; 9], b"").expect("control");
  }
  for kind in [Kind::Own, Kind::Reset, Kind::Shutdown] {
    assert_eq!(tx.queue(kind, zero, &[0; 9], b""), Err(Error::WouldBlock));
  }
  // What has a bound of its own does not wait for these.
  queue_head(&mut tx, sid(1), b"block", 0, 100, true, true).expect("head");
  tx.queue(Kind::Reply, zero, &[0; 9], b"").expect("reply");
  tx.queue(Kind::WindowUpdate, zero, &[0; 13], b"")
    .expect("credit");
  assert!(!offered(&mut tx).is_empty());
  tx.consume_transmit(13 + 9).expect("one of them");
  tx.queue(Kind::Own, zero, &[0; 9], b"").expect("control");
}

#[test]
fn the_last_goaway_has_a_place_when_every_bound_is_reached() {
  let zero = StreamId::ZERO;
  // A limit of no header blocks still lets one wait.
  let limits = limits().with_max_outbound_octets(1 << 16);
  let limits = limits.with_max_outbound_frames(0);
  let mut tx = TxEngine::new_in(&limits, Global);
  queue_head(&mut tx, sid(1), b"block", 0, 100, true, true).expect("head");
  for _ in 0..MAX_QUEUED_CONTROL {
    tx.queue(Kind::Own, zero, &[0; 9], b"").expect("control");
  }
  for _ in 0..MAX_QUEUED_WINDOW_UPDATES {
    tx.queue(Kind::WindowUpdate, zero, &[0; 13], b"")
      .expect("credit");
  }
  for _ in 0..limits.max_pending_control_frames() {
    tx.queue(Kind::Reply, zero, &[0; 9], b"").expect("reply");
  }
  tx.queue(Kind::LastGoAway, zero, &[7; 17], b"")
    .expect("GOAWAY");
  assert!(offered(&mut tx).ends_with(&[7; 17]));
}

/// A queue with a `Vec` for each frame.
struct Model {
  frames: Vec<(Kind, StreamId, Vec<u8>)>,
  taken: usize,
  fixed: usize,
  moved: usize,
}

impl Model {
  fn count(&self, is: impl Fn(Kind) -> bool) -> usize {
    self.frames.iter().filter(|(kind, ..)| is(*kind)).count()
  }

  fn answer(&self, kind: Kind, len: usize) -> Result<(), Error> {
    let own: usize = self
      .frames
      .iter()
      .filter(|(kind, ..)| kind.is_own())
      .map(|(_, _, frame)| frame.len())
      .sum();
    if matches!(kind, Kind::Head { .. }) && self.count(|k| matches!(k, Kind::Head { .. })) == 4 {
      Err(Error::WouldBlock)
    } else if kind.is_own() && len > 1_000 {
      Err(Error::BufferTooSmall(BufferTooSmallDetail::new(len, 1_000)))
    } else if kind.is_own() && own + len > 1_000 {
      Err(Error::WouldBlock)
    } else if kind.is_reply() && self.count(Kind::is_reply) == 6 {
      Err(Error::Protocol(H2Error::EnhanceYourCalm))
    } else {
      Ok(())
    }
  }

  fn insert(&mut self, kind: Kind, stream_id: StreamId, frame: Vec<u8>) {
    let mut at = self.fixed;
    if kind.is_urgent() || kind.is_reset() {
      while let Some((other, ..)) = self.frames.get(at)
        && (other.is_urgent() || (kind.is_reset() && other.is_reset()))
      {
        at += 1;
      }
    } else {
      at = self.frames.len();
    }
    for (i, (other, its, _)) in self.frames.iter().enumerate() {
      let holds_back = match kind {
        Kind::WindowUpdate => *other == Kind::Head { opens: true },
        _ => kind.is_reset(),
      };
      if holds_back && *its == stream_id && !stream_id.is_zero() {
        at = at.max(i + 1);
      }
    }
    if self.moved > 1_000 {
      at = self.frames.len();
    }
    self.moved += self.frames[at..]
      .iter()
      .map(|(_, _, frame)| frame.len())
      .sum::<usize>();
    self.frames.insert(at, (kind, stream_id, frame));
  }

  fn run(&self) -> Vec<u8> {
    let all: Vec<u8> = self
      .frames
      .iter()
      .flat_map(|(_, _, frame)| frame.iter().copied())
      .collect();
    all[self.taken..].to_vec()
  }

  fn consume(&mut self, written: usize) {
    self.moved = self.moved.saturating_sub(written);
    self.taken += written;
    while let Some((_, _, frame)) = self.frames.first()
      && frame.len() <= self.taken
    {
      self.taken -= frame.len();
      self.frames.remove(0);
    }
    self.fixed = usize::from(self.taken > 0);
  }
}

#[derive(Debug, Clone)]
enum Step {
  Queue(Kind, u32, usize),
  Head {
    stream: u32,
    len: usize,
    spare: usize,
    max_frag: usize,
    opens: bool,
    end_stream: bool,
  },
  Offer,
  /// Takes so many 1/256 of what waits.
  Consume(usize),
}

fn step() -> impl Strategy<Value = Step> {
  let kind = prop_oneof![
    Just(Kind::Own),
    Just(Kind::Reset),
    Just(Kind::ResetReply),
    Just(Kind::Reply),
    Just(Kind::PingAck),
    Just(Kind::WindowUpdate),
  ];
  let head = (
    1u32..=4,
    0usize..=300,
    0usize..=30,
    20usize..=120,
    any::<bool>(),
    any::<bool>(),
  );
  prop_oneof![
    6 => (kind, 0u32..=4, 1usize..=40).prop_map(|(kind, stream, len)| Step::Queue(kind, stream, len)),
    3 => head.prop_map(|(stream, len, spare, max_frag, opens, end_stream)| Step::Head {
      stream,
      len,
      spare,
      max_frag,
      opens,
      end_stream,
    }),
    2 => Just(Step::Offer),
    3 => (0usize..=256).prop_map(Step::Consume),
  ]
}

const MAX_STEPS: usize = if cfg!(miri) { 20 } else { 80 };

proptest! {
  #![proptest_config(ProptestConfig {
    cases: if cfg!(miri) { 2 } else { 256 },
    failure_persistence: None,
    ..ProptestConfig::default()
  })]

  #[test]
  fn the_run_is_what_a_queue_of_frames_gives(steps in prop::collection::vec(step(), 1..=MAX_STEPS)) {
    let limits = limits();
    let mut tx = TxEngine::new_in(&limits, Global);
    let mut model = Model { frames: Vec::new(), taken: 0, fixed: 0, moved: 0 };
    for (number, step) in (0u8..).zip(steps) {
      match step {
        Step::Queue(kind, stream, len) => {
          // A reset belongs to a stream, credit may, and nothing else does.
          let stream = match kind {
            Kind::Reset | Kind::ResetReply => stream.max(1),
            Kind::WindowUpdate => stream,
            _ => 0,
          };
          let stream_id = StreamId::from_wire(stream);
          let frame = vec![number; len];
          let answer = tx.queue(kind, stream_id, &frame[..len / 2], &frame[len / 2..]);
          prop_assert_eq!(&answer, &model.answer(kind, len));
          if answer.is_ok() {
            model.insert(kind, stream_id, frame);
          }
        }
        Step::Head { stream, len, spare, max_frag, opens, end_stream } => {
          let kind = Kind::Head { opens };
          let block = vec![number; len];
          let answer =
            queue_head(&mut tx, sid(stream), &block, spare, max_frag, opens, end_stream);
          let most = framed_header_block_len(len + spare, max_frag).expect("length");
          prop_assert_eq!(&answer, &model.answer(kind, most));
          if answer.is_ok() {
            model.insert(kind, sid(stream), framed(sid(stream), &block, max_frag, end_stream));
          }
        }
        Step::Offer => {
          prop_assert_eq!(offered(&mut tx), model.run());
          model.fixed = model.frames.len();
        }
        Step::Consume(part) => {
          let written = model.run().len() * part / 256;
          prop_assert_eq!(tx.consume_transmit(written), Ok(()));
          if written > 0 {
            model.consume(written);
          }
        }
      }
      prop_assert_eq!(tx.queued_octets(), model.run().len());
      prop_assert_eq!(tx.moved_octets(), model.moved);
      prop_assert_eq!(tx.is_empty(), model.frames.is_empty());
      prop_assert_eq!(tx.queued_window_updates(), model.count(|kind| kind == Kind::WindowUpdate));
      prop_assert!(tx.memory() <= most_octets(&limits));
    }
    prop_assert_eq!(offered(&mut tx), model.run());
  }
}
