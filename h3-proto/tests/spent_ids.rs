//! A request stream that is over: reset by us, rejected by our GOAWAY, or reset for
//! what its peer sent. Whatever still arrives for its id is absorbed, its abort goes out
//! once, and the connection goes on.

#![cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]

use h3_proto::{
  Client, Connection, General, H3Error, Limits, Role, Server, StreamId, StreamKind, StreamRole,
};

/// The peer's control stream: its type byte, then an empty SETTINGS frame. Delivered
/// before any late bytes, so a late DATA frame misrouted as a new uni stream would be a
/// second control stream — H3_STREAM_CREATION_ERROR — rather than quietly become the first.
const PEER_CONTROL: &[u8] = &[0x00, 0x04, 0x00];

/// A started connection that has sent its setup and has the peer's SETTINGS, which came on
/// the peer's control stream `peer`.
fn connection<Ro: Role>(peer: StreamId) -> Connection<Ro, General> {
  let mut c = Connection::new(Limits::new());
  c.start().expect("start");
  while c.poll_transmit().is_some() {}
  let mut scratch = [0u8; 256];
  if let Ok(mut frames) = c.handle_stream(peer, PEER_CONTROL, &mut scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  assert!(c.peer_settings().is_some());
  c
}

/// A late DATA frame. Its type byte, `0x00`, is the control stream type.
const LATE_DATA: &[u8] = &[0x00, 0x04, b'l', b'a', b't', b'e'];

/// A request HEADERS frame carrying only `:status 200` (static index 25): a malformed
/// request, so the `Frames` carrier resets its stream with H3_MESSAGE_ERROR.
const MALFORMED_REQUEST: &[u8] = &[0x01, 0x03, 0x00, 0x00, 0xd9];

/// A valid GET request HEADERS frame, as a `General` client encodes it.
fn valid_request_wire() -> ([u8; 256], usize) {
  let mut wire = [0u8; 256];
  let mut client = connection::<Client>(StreamId::new(3));
  let get: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "example.com"),
  ];
  client
    .open_request(StreamId::new(0), get)
    .expect("open_request");
  let t = client.poll_transmit().expect("request HEADERS");
  let n = t.bytes().len();
  wire[..n].copy_from_slice(t.bytes());
  (wire, n)
}

#[test]
fn reset_ids_absorb_late_bytes_past_any_fixed_table() {
  // A sequence past any fixed table: a server resets 64 request streams
  // one after another and never gets a close callback for any of them. Then, while a
  // further carrier-deferred reset `A` is pending, late bytes arrive on every reset id.
  // No connection error; each id's RESET_STREAM goes out exactly once, with its original
  // code; and A's reset drains with its own. 64 is more than any fixed per-id table could
  // hold, and none exists: an id with no request entry is routed by its type.
  let mut server = connection::<Server>(StreamId::new(2));
  let mut scratch = [0u8; 256];
  const RESETS: u64 = 64;
  for n in 1..=RESETS {
    let id = StreamId::new(4 * n);
    let code = if n % 2 == 0 {
      H3Error::RequestCancelled.code()
    } else {
      H3Error::RequestRejected.code()
    };
    server.provide_stream(StreamRole::Request, id);
    server.reset_stream(id, code);
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::ResetStream { id, code })
    );
    assert_eq!(
      server.poll_transmit().map(|t| t.kind()),
      Some(StreamKind::StopSending { id, code })
    );
    assert!(server.poll_transmit().is_none());
  }
  let a = StreamId::new(0);
  server.provide_stream(StreamRole::Request, a);
  let a_code = {
    let mut frames = server
      .handle_stream(a, MALFORMED_REQUEST, &mut scratch)
      .expect("iterator");
    match frames.next() {
      Err(e) => e.code(),
      Ok(_) => panic!("a malformed request is a stream error"),
    }
  };
  for n in 1..=RESETS {
    let mut frames = server
      .handle_stream(StreamId::new(4 * n), LATE_DATA, &mut scratch)
      .expect("late bytes on a reset id are absorbed");
    assert!(
      matches!(frames.next(), Ok(None)),
      "no frame on reset id {}",
      4 * n
    );
  }
  assert_eq!(server.poll_event(), None, "no connection error");
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::ResetStream {
      id: a,
      code: a_code
    })
  );
  assert_eq!(
    server.poll_transmit().map(|t| t.kind()),
    Some(StreamKind::StopSending {
      id: a,
      code: a_code
    })
  );
  assert!(
    server.poll_transmit().is_none(),
    "no reset id is reset twice"
  );
  assert_eq!(server.poll_event(), None);
}

#[test]
fn peer_fin_with_three_unrelated_aborts_pending_resets_its_stream() {
  // Three unrelated required aborts are pending and
  // undrained — two explicit resets and a carrier-deferred reset `A` — when stream `B`
  // ends with an incomplete FIN, or with a clean FIN after being abandoned while idle.
  // No connection error, and B gets the reset it is owed: all four drain once each, in
  // the order recorded, B's without STOP_SENDING (its peer half ended with the FIN).
  let (wire, wire_len) = valid_request_wire();
  for abandoned_idle in [false, true] {
    let mut server = connection::<Server>(StreamId::new(2));
    let mut scratch = [0u8; 256];
    let cancelled = H3Error::RequestCancelled.code();
    let explicit = [StreamId::new(4), StreamId::new(8)];
    for id in explicit {
      server.provide_stream(StreamRole::Request, id);
      server.reset_stream(id, cancelled);
    }
    let a = StreamId::new(12);
    server.provide_stream(StreamRole::Request, a);
    let a_code = {
      let mut frames = server
        .handle_stream(a, MALFORMED_REQUEST, &mut scratch)
        .expect("iterator");
      match frames.next() {
        Err(e) => e.code(),
        Ok(_) => panic!("a malformed request is a stream error"),
      }
    };
    let b = StreamId::new(16);
    server.provide_stream(StreamRole::Request, b);
    let b_code = if abandoned_idle {
      {
        // Decoded on the drop path and never observed: B is abandoned while idle.
        let _frames = server
          .handle_stream(b, &wire[..wire_len], &mut scratch)
          .expect("iterator");
      }
      let _ = server.handle_stream_fin(b);
      H3Error::RequestRejected.code()
    } else {
      // A FIN before any HEADERS: an incomplete request.
      let _ = server.handle_stream_fin(b);
      H3Error::RequestIncomplete.code()
    };
    assert_eq!(
      server.poll_event(),
      None,
      "no connection error (abandoned_idle={abandoned_idle})"
    );
    let expected = [
      StreamKind::ResetStream {
        id: explicit[0],
        code: cancelled,
      },
      StreamKind::StopSending {
        id: explicit[0],
        code: cancelled,
      },
      StreamKind::ResetStream {
        id: explicit[1],
        code: cancelled,
      },
      StreamKind::StopSending {
        id: explicit[1],
        code: cancelled,
      },
      StreamKind::ResetStream {
        id: a,
        code: a_code,
      },
      StreamKind::StopSending {
        id: a,
        code: a_code,
      },
      StreamKind::ResetStream {
        id: b,
        code: b_code,
      },
    ];
    for want in expected {
      assert_eq!(
        server.poll_transmit().map(|t| t.kind()),
        Some(want),
        "abandoned_idle={abandoned_idle}"
      );
    }
    assert!(server.poll_transmit().is_none());
    assert_eq!(server.poll_event(), None);
  }
}

/// How `spent_ids_in_every_order_never_fail_and_reset_once` ends one of its two
/// request streams.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kill {
  /// The driver's `reset_stream`.
  Explicit,
  /// A malformed request, reset by the `Frames` carrier and reconciled later.
  Carrier,
  /// A request at or above our GOAWAY identifier: a best-effort rejection.
  Goaway,
}

/// How the peer in `spent_ids_in_every_order_never_fail_and_reset_once` ends its
/// sending half of a stream.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Close {
  Fin,
  Reset,
}

const ORDER_KILLS: [Kill; 3] = [Kill::Explicit, Kill::Carrier, Kill::Goaway];

/// The size of `spent_ids_in_every_order_never_fail_and_reset_once`: every pair of
/// kills and of closes, every order of the two streams' three steps that keeps each
/// stream's own order (20), and both drain cadences: 3² × 2² × 20 × 2.
const ORDER_RUNS: u32 = 1440;

/// The code the explicit kills of `spent_ids_in_every_order_never_fail_and_reset_once`
/// reset with.
const EXPLICIT_CODE: u64 = H3Error::RequestCancelled.code();
/// The code the unrelated abort `Z` of `spent_ids_in_every_order_never_fail_and_reset_once`
/// resets with.
const Z_CODE: u64 = H3Error::GeneralProtocol.code();
/// The code the peer of `spent_ids_in_every_order_never_fail_and_reset_once` resets
/// with.
const PEER_CODE: u64 = H3Error::RequestCancelled.code();

/// What one run of `spent_ids_in_every_order_never_fail_and_reset_once` saw leave the
/// connection. Per stream (A, B, then the unrelated Z): the number of `RESET_STREAM`s and
/// the last one's code. And the signals that broke a rule: a `STOP_SENDING` after the
/// stream's peer half had closed, or a signal for any other stream.
#[derive(Default)]
struct OrderSeen {
  resets: [u32; 3],
  codes: [u64; 3],
  stop_after_close: u32,
  stray: u32,
}

/// Polls every queued transmit, tallying the abort signals of
/// `spent_ids_in_every_order_never_fail_and_reset_once` into `seen`. `streams` are A, B
/// and Z; `closed[i]` says whether `streams[i]`'s peer half has closed.
fn order_drain(
  server: &mut Connection<Server, General>,
  streams: [StreamId; 3],
  closed: [bool; 3],
  seen: &mut OrderSeen,
) {
  while let Some(t) = server.poll_transmit() {
    match t.kind() {
      StreamKind::ResetStream { id, code } => match streams.iter().position(|&s| s == id) {
        Some(i) => {
          seen.resets[i] += 1;
          seen.codes[i] = code;
        }
        None => seen.stray += 1,
      },
      StreamKind::StopSending { id, .. } => match streams.iter().position(|&s| s == id) {
        Some(i) if closed[i] => seen.stop_after_close += 1,
        Some(_) => {}
        None => seen.stray += 1,
      },
      _ => {}
    }
  }
}

/// Kills stream `id` the `kill` way; returns the code its `RESET_STREAM` must carry.
fn order_kill(
  server: &mut Connection<Server, General>,
  kill: Kill,
  id: StreamId,
  scratch: &mut [u8],
) -> u64 {
  match kill {
    Kill::Explicit => {
      server.reset_stream(id, EXPLICIT_CODE);
      EXPLICIT_CODE
    }
    Kill::Carrier => {
      let mut frames = server
        .handle_stream(id, MALFORMED_REQUEST, scratch)
        .expect("iterator");
      match frames.next() {
        Err(e) => e.code(),
        Ok(_) => panic!("a malformed request is a stream error"),
      }
    }
    Kill::Goaway => {
      server.provide_stream(StreamRole::Request, id);
      H3Error::RequestRejected.code()
    }
  }
}

/// One run of `spent_ids_in_every_order_never_fail_and_reset_once`. `kills` and `closes`
/// are A's and B's; step `pos` (of six) is A's when bit `pos` of `mask` is set, else B's.
/// Each stream's own steps run in order: its kill, late
/// bytes, then the peer's close. `eager` drains every transmit after each step; otherwise
/// only at the end, when the reset channel holds up to three required aborts (Z's, and
/// A's and B's).
fn order_run(kills: [Kill; 2], closes: [Close; 2], mask: u8, eager: bool) {
  let case = format!("kills={kills:?} closes={closes:?} mask={mask:06b} eager={eager}");
  let mut server = connection::<Server>(StreamId::new(2));
  let mut scratch = [0u8; 256];
  // Z: an unrelated required abort, undrained until the driver polls.
  let z = StreamId::new(0);
  server.provide_stream(StreamRole::Request, z);
  server.reset_stream(z, Z_CODE);
  // Accepted streams take 4, 8, …; GOAWAY rejections the identifier and above.
  let mut ids = [StreamId::new(0); 2];
  let mut next = 4u64;
  for (id, kill) in ids.iter_mut().zip(kills) {
    if matches!(kill, Kill::Explicit | Kill::Carrier) {
      *id = StreamId::new(next);
      next += 4;
      server.provide_stream(StreamRole::Request, *id);
    }
  }
  if kills.contains(&Kill::Goaway) {
    let mut at = server
      .goaway()
      .expect("goaway")
      .expect("a GOAWAY identifier");
    for (id, kill) in ids.iter_mut().zip(kills) {
      if kill == Kill::Goaway {
        *id = StreamId::new(at);
        at += 4;
      }
    }
  }
  let streams = [ids[0], ids[1], z];
  let mut expected = [0u64, 0, Z_CODE];
  let mut closed = [false; 3];
  let mut steps = [0u8; 2];
  let mut seen = OrderSeen::default();
  for pos in 0..6u8 {
    let x = usize::from((mask & (1 << pos)) == 0);
    let id = ids[x];
    match steps[x] {
      0 => expected[x] = order_kill(&mut server, kills[x], id, &mut scratch),
      1 => {
        let mut frames = server
          .handle_stream(id, LATE_DATA, &mut scratch)
          .expect("late bytes on a spent id are absorbed");
        assert!(
          matches!(frames.next(), Ok(None)),
          "late bytes yield nothing: {case}"
        );
      }
      _ => {
        match closes[x] {
          Close::Fin => {
            let _ = server.handle_stream_fin(id);
          }
          Close::Reset => server.handle_stream_reset(id, PEER_CODE),
        }
        closed[x] = true;
      }
    }
    steps[x] += 1;
    if eager {
      order_drain(&mut server, streams, closed, &mut seen);
    }
  }
  order_drain(&mut server, streams, closed, &mut seen);
  assert_eq!(server.poll_event(), None, "no connection error: {case}");
  assert_eq!(
    seen.resets,
    [1, 1, 1],
    "one RESET_STREAM per stream: {case}"
  );
  assert_eq!(seen.codes, expected, "each with its original code: {case}");
  assert_eq!(
    seen.stop_after_close, 0,
    "no STOP_SENDING once the peer half closed: {case}"
  );
  assert_eq!(seen.stray, 0, "no signal for any other stream: {case}");
}

#[test]
fn spent_ids_in_every_order_never_fail_and_reset_once() {
  // Spent-id sequences in every order of a small set. Two request streams, A and
  // B, are each killed one of the `ORDER_KILLS` ways, then get late bytes, then their peer's
  // FIN or RESET_STREAM. The six steps run in every interleaving that keeps each stream's
  // own order, with the driver draining its transmits after every step or only at the end
  // — when an unrelated required abort, Z, is pending too, so the reset channel holds up
  // to three. Every run: no connection error, exactly one RESET_STREAM per stream with
  // its original code, and STOP_SENDING only while the stream's peer half is open, for a
  // driver that provides each id once. `ORDER_RUNS` states the size.
  let mut runs = 0u32;
  for ka in ORDER_KILLS {
    for kb in ORDER_KILLS {
      for ca in [Close::Fin, Close::Reset] {
        for cb in [Close::Fin, Close::Reset] {
          for mask in 0u8..64 {
            if mask.count_ones() != 3 {
              continue;
            }
            order_run([ka, kb], [ca, cb], mask, false);
            order_run([ka, kb], [ca, cb], mask, true);
            runs += 2;
          }
        }
      }
    }
  }
  assert_eq!(runs, ORDER_RUNS);
}
