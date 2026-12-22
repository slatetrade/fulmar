use super::*;
use proptest::prelude::*;
use std::{vec, vec::Vec};

/// A cursor between two calls, in the state that the arguments say.
fn cursor(plaintext: usize, tls: usize, window: &[u8]) -> Cursor {
  let mut cursor = Cursor::at(plaintext, tls, window.len());
  cursor.note(window);
  cursor
}

/// `P`, `T` and `L`.
fn state(cursor: &Cursor) -> (usize, usize, usize) {
  (cursor.plaintext, cursor.tls, cursor.len)
}

fn to_end(start: usize, end: usize, count: usize) -> Option<Shift> {
  Some(Shift::ToEnd(Span { start, end, count }))
}

fn to_front(start: usize, end: usize, count: usize) -> Option<Shift> {
  Some(Shift::ToFront(Span { start, end, count }))
}

#[test]
fn the_first_plaintext_stays_where_it_is() {
  let mut cursor = cursor(0, 0, &[0; 100]);
  // A header of 5, 10 bytes of plaintext and a tag of 17, with 68 bytes behind.
  assert_eq!(cursor.place(5..15, 32), Ok(Plan::advance(5)));
  assert_eq!(state(&cursor), (10, 27, 95));
}

#[test]
fn a_smaller_leftover_moves_forward() {
  let mut cursor = cursor(4, 21, &[0; 100]);
  assert_eq!(
    cursor.place(5..15, 32),
    Ok(Plan {
      shift: to_end(0, 26, 4),
      advance: 22,
    })
  );
  assert_eq!(state(&cursor), (14, 31, 78));
}

#[test]
fn a_smaller_record_moves_back() {
  let mut cursor = cursor(11, 28, &[0; 100]);
  assert_eq!(
    cursor.place(5..15, 32),
    Ok(Plan {
      shift: to_front(11, 43, 10),
      advance: 0,
    })
  );
  assert_eq!(state(&cursor), (21, 60, 100));
}

#[test]
fn a_payload_outside_the_released_bytes_is_refused() {
  let mut cursor = cursor(3, 20, &[0; 50]);
  let refused = Err(Refusal::ForeignPayload);
  // It ends behind the released bytes, it runs backwards, more was released than
  // there is, or an offset overflows.
  assert_eq!(cursor.place(5..15, 14), refused);
  #[allow(clippy::reversed_empty_ranges)]
  let backwards = 15..5;
  assert_eq!(cursor.place(backwards, 30), refused);
  assert_eq!(cursor.place(5..15, 31), refused);
  assert_eq!(cursor.place(5..15, usize::MAX), refused);
  assert_eq!(
    cursor.place(usize::MAX - 1..usize::MAX, usize::MAX),
    refused
  );
  assert_eq!(cursor.settle(31), refused);
  assert_eq!(state(&cursor), (3, 20, 50));
}

#[test]
fn an_empty_payload_is_no_plaintext() {
  let mut empty = cursor(0, 0, &[0; 50]);
  assert_eq!(empty.place(5..5, 22), Ok(Plan::advance(22)));
  assert_eq!(state(&empty), (0, 0, 28));

  let mut leftover = cursor(30, 40, &[0; 90]);
  assert_eq!(leftover.place(5..5, 20), Ok(Plan::advance(0)));
  assert_eq!(state(&leftover), (30, 60, 90));
}

#[test]
fn consuming_everything_drops_the_dead_bytes_too() {
  let mut cursor = cursor(10, 27, &[0; 60]);
  assert_eq!(cursor.consume(10), Ok(Plan::advance(27)));
  assert_eq!(state(&cursor), (0, 0, 33));
}

#[test]
fn a_leftover_is_moved_only_past_more_dead_bytes_than_it_has() {
  // 17 dead bytes, and 17 left: they stay.
  let mut stays = cursor(20, 37, &[0; 60]);
  assert_eq!(stays.consume(3), Ok(Plan::advance(3)));
  assert_eq!(state(&stays), (17, 34, 57));

  // 17 dead bytes, and 16 left: they move.
  let mut moves = cursor(20, 37, &[0; 60]);
  assert_eq!(
    moves.consume(4),
    Ok(Plan {
      shift: to_end(4, 37, 16),
      advance: 21,
    })
  );
  assert_eq!(state(&moves), (16, 16, 39));
}

#[test]
fn consuming_more_than_there_is_is_refused() {
  let mut cursor = cursor(10, 27, &[0; 60]);
  let refused = ConsumeOverrun::new(11, 10);
  assert_eq!(cursor.consume(11), Err(Refusal::ConsumeOverrun(refused)));
  assert_eq!(state(&cursor), (10, 27, 60));
}

#[test]
fn a_window_that_was_not_advanced_as_planned_is_refused() {
  let mut cursor = cursor(10, 27, &[0; 60]);
  assert_eq!(cursor.consume(10), Ok(Plan::advance(27)));
  assert_eq!(cursor.leave(&[0; 60]), Err(Refusal::AdvanceRefused));
  assert_eq!(cursor.leave(&[0; 32]), Err(Refusal::AdvanceRefused));
  assert_eq!(cursor.leave(&[0; 33]), Ok(()));
}

#[test]
fn debug_prints_no_byte() {
  let text = std::format!("{:?}", cursor(1, 2, &[0xab; 40]));
  assert_eq!(text, "Cursor { plaintext: 1, tls: 2, len: 40 }");
}

proptest! {
  /// I1, I2 and I3 after any single call, from any state between two calls.
  #[test]
  fn the_offsets_stay_in_order(
    plaintext in 0usize..60,
    dead in 0usize..60,
    pending in 0usize..60,
    start in 0usize..70,
    end in 0usize..70,
    released in 0usize..70,
    consumed in 0usize..70,
  ) {
    let tls = if plaintext == 0 { 0 } else { plaintext + dead };
    let window = vec![0; tls + pending];

    let mut placed = cursor(plaintext, tls, &window);
    let possible = start <= end && end <= released && released <= pending;
    let plan = placed.place(start..end, released);
    assert_eq!(plan.is_ok(), possible);
    if let Ok(plan) = plan {
      let (p, t, l) = state(&placed);
      assert!(p <= t && t <= l);
      assert!(p != 0 || t == 0);
      assert_eq!(p, plaintext + (end - start));
      assert_eq!(l, window.len() - plan.advance);
      assert_eq!(l - t, pending - released);
    }

    let mut settled = cursor(plaintext, tls, &window);
    let plan = settled.settle(released);
    assert_eq!(plan.is_ok(), released <= pending);
    if let Ok(plan) = plan {
      assert_settled(&settled, plan, 0);
      assert_eq!(settled.plaintext, plaintext);
      assert_eq!(settled.len, window.len() - plan.advance);
      assert_eq!(settled.pending(), pending - released);
    }

    let mut shorter = cursor(plaintext, tls, &window);
    let plan = shorter.consume(consumed);
    assert_eq!(plan.is_ok(), consumed <= plaintext);
    if let Ok(plan) = plan {
      assert_settled(&shorter, plan, consumed);
      assert_eq!(shorter.plaintext, plaintext - consumed);
      assert_eq!(shorter.len, window.len() - plan.advance);
      assert_eq!(shorter.pending(), pending);
    }
  }

  /// I4: a window that lost bytes is refused, whichever side it lost them on,
  /// and one that gained some at its end is taken.
  #[test]
  fn a_shorter_window_is_refused(
    plaintext in 0usize..40,
    dead in 0usize..40,
    pending in 0usize..40,
    lost in 1usize..120,
    gained in 0usize..40,
  ) {
    let tls = if plaintext == 0 { 0 } else { plaintext + dead };
    let mut window: Vec<u8> = (0..tls + pending).map(|byte| byte as u8).collect();
    let cursor = cursor(plaintext, tls, &window);

    if let Some(len) = window.len().checked_sub(lost) {
      let refused = Err(Refusal::WindowShrunk(WindowShrunk::new(window.len(), len)));
      assert_eq!(cursor.check(&window[..len]), refused);
      assert_eq!(cursor.check(&window[lost..]), refused);
    }
    window.resize(window.len() + gained, 0xff);
    assert_eq!(cursor.check(&window), Ok(()));
  }

  /// I7: the first 16 bytes of the TLS region are compared, all of them and no
  /// others.
  #[test]
  fn a_changed_front_is_refused(
    plaintext in 0usize..40,
    dead in 0usize..40,
    pending in 0usize..40,
    gained in 0usize..40,
    changed in 0usize..160,
    flip in 1u8..,
  ) {
    let tls = if plaintext == 0 { 0 } else { plaintext + dead };
    let mut window: Vec<u8> = (0..tls + pending).map(|byte| byte as u8).collect();
    let mut cursor = cursor(plaintext, tls, &window);
    window.resize(window.len() + gained, 0xee);

    let compared = tls..tls + pending.min(16);
    if let Some(byte) = window.get_mut(changed) {
      *byte ^= flip;
    }
    let same = !compared.contains(&changed) || changed >= window.len();
    let expected = if same { Ok(()) } else { Err(Refusal::WindowReplaced) };
    assert_eq!(cursor.check(&window), expected);
    assert_eq!(cursor.enter(&window), expected);
  }
}

/// I2 and I3, and that a squeeze pays for itself.
fn assert_settled(cursor: &Cursor, plan: Plan, consumed: usize) {
  let (p, t, l) = state(cursor);
  assert!(p <= t && t <= l);
  if p == 0 {
    assert_eq!(t, 0);
    assert_eq!(plan.shift, None);
  }
  assert!(t - p <= p);
  if let Some(Shift::ToEnd(span)) = plan.shift {
    assert_eq!(span.count, p);
    assert!(plan.advance - consumed > span.count);
  }
}

/// The cursor and the step that carries out its plans, over a stand-in for
/// rustls that decrypts in place, releases, and retains as rustls does.
#[cfg(any(feature = "std", feature = "alloc"))]
mod model {
  use super::*;
  use crate::{record_io::apply, rx::RxBuf, vec_rx::VecRx};
  use std::collections::VecDeque;

  /// What the stand-in "encrypts" with.
  const MASK: u8 = 0x5a;

  /// A record: what stands before its plaintext, the plaintext's length, and
  /// what stands behind it.
  #[derive(Clone, Copy, Debug)]
  struct Record {
    header: usize,
    payload: usize,
    trailer: usize,
    /// Whether rustls keeps it until the next record that it does not keep, as
    /// it does with the parts of a handshake message.
    kept: bool,
  }

  impl Record {
    fn len(&self) -> usize {
      self.header + self.payload + self.trailer
    }
  }

  /// The part of rustls that matters here.
  struct Engine {
    /// The records from the front of the TLS region on.
    records: VecDeque<Record>,
    /// How many of them it has read and kept, and their length.
    kept: usize,
    read: usize,
  }

  impl Engine {
    /// Reads records until one of them has plaintext. Returns where that lies,
    /// and how many bytes it gives up.
    fn run(&mut self, region: &mut [u8]) -> (Option<Range<usize>>, usize) {
      let mut released = 0;
      while let Some(record) = self.records.get(self.kept).copied() {
        let start = released + self.read;
        let Some(bytes) = region.get_mut(start..start + record.len()) else {
          break;
        };
        // Everything about the record changes while it is opened.
        for byte in bytes.iter_mut() {
          *byte ^= MASK;
        }
        self.read += record.len();
        self.kept += 1;
        if record.kept {
          continue;
        }
        self.records.drain(..self.kept);
        released += self.read;
        self.kept = 0;
        self.read = 0;
        if record.payload != 0 {
          let payload = start + record.header..start + record.header + record.payload;
          return (Some(payload), released);
        }
      }
      (None, released)
    }
  }

  #[derive(Clone, Copy, Debug)]
  enum Step {
    Receive(usize),
    Process,
    /// Consumes this many 256ths of the plaintext.
    Consume(usize),
    /// Moves the window: to the front of its buffer, or into another one.
    Compact,
    Relocate,
  }

  fn records() -> impl Strategy<Value = Vec<Record>> {
    // Sizes around those of real records, and the ones where the cursor changes
    // its mind: as many plaintext bytes as dead ones, and one more or less.
    let payload = prop_oneof![
      2 => 0usize..4,
      3 => 14usize..26,
      2 => 0usize..200,
    ];
    let record = (0usize..14, payload, 0usize..30, prop::bool::weighted(0.15)).prop_map(
      |(header, payload, trailer, kept)| Record {
        header: header + 1,
        payload: if kept { 0 } else { payload },
        trailer,
        kept,
      },
    );
    prop::collection::vec(record, 1..30)
  }

  fn steps() -> impl Strategy<Value = Vec<Step>> {
    let step = prop_oneof![
      4 => (1usize..60).prop_map(Step::Receive),
      1 => (1usize..600).prop_map(Step::Receive),
      6 => Just(Step::Process),
      2 => Just(Step::Consume(256)),
      3 => (0usize..=256).prop_map(Step::Consume),
      1 => Just(Step::Compact),
      1 => Just(Step::Relocate),
    ];
    prop::collection::vec(step, 0..300)
  }

  struct Run {
    cursor: Cursor,
    rx: VecRx,
    engine: Engine,
    /// The plaintext of all the records.
    plaintext: Vec<u8>,
    /// How much of it was placed, and how much of that was consumed.
    placed: usize,
    consumed: usize,
  }

  impl Run {
    fn process(&mut self) {
      self.cursor.enter(self.rx.window()).unwrap();
      let tls = self.cursor.tls();
      let left = self.cursor.plaintext();
      let (payload, released) = self.engine.run(&mut self.rx.window()[tls..]);
      let behind = self.rx.window()[tls + released..].to_vec();

      let count = payload.as_ref().map_or(0, Range::len);
      let plan = match payload {
        Some(payload) => self.cursor.place(payload, released),
        None => self.cursor.settle(released),
      }
      .unwrap();
      if count == 0 {
        assert_settled(&self.cursor, plan, 0);
      } else {
        // The smaller side moves, and nothing at all when nothing was left.
        let moved = match plan.shift {
          None => 0,
          Some(Shift::ToEnd(span) | Shift::ToFront(span)) => span.count,
        };
        assert_eq!(moved, left.min(count));
      }
      self.carry_out(plan);
      self.placed += count;

      // I5: what was not released is untouched, and still where it was.
      let tls = self.cursor.tls();
      assert_eq!(self.rx.window()[tls..], behind);
      self.check();
    }

    fn consume(&mut self, count: usize) {
      self.cursor.enter(self.rx.window()).unwrap();
      let tls = self.cursor.tls();
      let behind = self.rx.window()[tls..].to_vec();
      let plan = self.cursor.consume(count).unwrap();
      assert_settled(&self.cursor, plan, count);
      self.carry_out(plan);
      self.consumed += count;
      let tls = self.cursor.tls();
      assert_eq!(self.rx.window()[tls..], behind);
      self.check();
    }

    fn carry_out(&mut self, plan: Plan) {
      apply(&mut self.rx, plan).unwrap();
      self.cursor.leave(self.rx.window()).unwrap();
    }

    /// I6: the window begins with the plaintext that was placed and not
    /// consumed.
    fn check(&mut self) {
      let plaintext = self.cursor.plaintext();
      assert_eq!(plaintext, self.placed - self.consumed);
      assert_eq!(
        self.rx.window()[..plaintext],
        self.plaintext[self.consumed..self.placed]
      );
    }
  }

  proptest! {
    #![proptest_config(ProptestConfig::with_cases(1_000))]

    #[test]
    fn the_plaintext_is_what_the_records_carry(records in records(), steps in steps()) {
      let mut wire = VecDeque::new();
      let mut plaintext = Vec::new();
      for record in &records {
        wire.extend(vec![0xd0 ^ MASK; record.header]);
        for _ in 0..record.payload {
          // Unlike the dead bytes, and different from its neighbours.
          let byte = (plaintext.len() % 199) as u8;
          plaintext.push(byte);
          wire.push_back(byte ^ MASK);
        }
        wire.extend(vec![0xde ^ MASK; record.trailer]);
      }
      let mut run = Run {
        cursor: Cursor::new(),
        rx: VecRx::new(),
        engine: Engine {
          records: records.iter().copied().collect(),
          kept: 0,
          read: 0,
        },
        plaintext,
        placed: 0,
        consumed: 0,
      };

      for step in steps {
        match step {
          Step::Receive(count) => {
            let received: Vec<u8> = wire.drain(..count.min(wire.len())).collect();
            run.rx.extend_from_slice(&received);
          }
          Step::Process => run.process(),
          Step::Consume(share) => run.consume(run.cursor.plaintext() * share / 256),
          Step::Compact => run.rx.compact(),
          Step::Relocate => {
            let mut other = VecRx::new();
            other.extend_from_slice(run.rx.window());
            run.rx = other;
          }
        }
      }

      // Whatever happened, the rest arrives, and all of it comes out.
      let received: Vec<u8> = wire.into_iter().collect();
      run.rx.extend_from_slice(&received);
      for _ in 0..=records.len() {
        run.process();
      }
      let total: usize = records.iter().map(|record| record.payload).sum();
      assert_eq!(run.placed, total);
      run.consume(run.cursor.plaintext());
      assert_eq!(run.consumed, total);
    }

    /// The case that a protocol core is written for costs no move at all.
    #[test]
    fn a_record_consumed_whole_never_moves(records in records(), piece in 1usize..500) {
      let mut cursor = Cursor::new();
      let mut rx = VecRx::new();
      let mut engine = Engine {
        records: records.iter().copied().collect(),
        kept: 0,
        read: 0,
      };
      let wire = vec![0; records.iter().map(Record::len).sum()];
      for received in wire.chunks(piece) {
        rx.extend_from_slice(received);
        loop {
          cursor.enter(rx.window()).unwrap();
          let (payload, released) = engine.run(&mut rx.window()[cursor.tls()..]);
          let more = payload.is_some();
          let plan = match payload {
            Some(payload) => cursor.place(payload, released),
            None => cursor.settle(released),
          }
          .unwrap();
          assert_eq!(plan.shift, None);
          apply(&mut rx, plan).unwrap();
          cursor.leave(rx.window()).unwrap();

          let plan = cursor.consume(cursor.plaintext()).unwrap();
          assert_eq!(plan.shift, None);
          apply(&mut rx, plan).unwrap();
          cursor.leave(rx.window()).unwrap();
          if !more {
            break;
          }
        }
      }
    }
  }
}
