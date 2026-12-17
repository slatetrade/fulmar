//! Fuzz: the permessage-deflate Connection receive path never panics on
//! arbitrary bytes under either role, takeover mode, or a small
//! `max_message_size`, and terminal means terminal.
#![no_main]

use libfuzzer_sys::fuzz_target;
use std::hint::black_box;
use websocket_proto::{
  Connection, ConnectionConfig,
  connection::{
    Event,
    role::{Client, Role, Server},
  },
  negotiation::{Negotiated, ServerDeflateConfig, accept_deflate_offer},
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct FuzzInstant(u64);

impl websocket_proto::time::Instant for FuzzInstant {
  fn checked_add_duration(self, dur: core::time::Duration) -> Option<Self> {
    u64::try_from(dur.as_micros())
      .ok()
      .and_then(|m| self.0.checked_add(m))
      .map(Self)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<core::time::Duration> {
    self
      .0
      .checked_sub(earlier.0)
      .map(core::time::Duration::from_micros)
  }
}

struct ZeroRng;

impl rand_core::TryRng for ZeroRng {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    Ok(0)
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    Ok(0)
  }

  fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
    dest.fill(0);
    Ok(())
  }
}

fn negotiated_deflate(no_context_takeover: bool) -> Negotiated {
  let cfg = ServerDeflateConfig::new()
    .with_require_client_no_context_takeover(no_context_takeover)
    .with_server_no_context_takeover(no_context_takeover);
  let (params, _) = accept_deflate_offer([b"permessage-deflate".as_slice()], &cfg)
    .expect("default offer must be accepted");
  Negotiated::none().with_deflate(Some(params))
}

fn feed_chunk<Ro: Role>(
  conn: &mut Connection<FuzzInstant, Ro>,
  piece: &[u8],
  observe: bool,
  terminal_seen: &mut bool,
) {
  let mut buf = piece.to_vec();
  let res = if observe {
    conn.observe(FuzzInstant(0), &mut buf)
  } else {
    conn.handle(FuzzInstant(0), &mut buf)
  };
  match res {
    Err(_) => assert!(*terminal_seen, "Terminal error before any Closed event"),
    Ok(mut events) => {
      while let Some(e) = events.next() {
        assert!(!*terminal_seen, "event after Closed");
        match e {
          Event::BinaryChunk(chunk) => {
            black_box(chunk.iter().fold(0u8, |acc, &b| acc.wrapping_add(b)));
          }
          Event::TextChunk(chunk) => {
            let sum = chunk
              .prefix()
              .bytes()
              .chain(chunk.body().bytes())
              .fold(0u8, |acc, b| acc.wrapping_add(b));
            black_box(sum);
          }
          Event::Closed(_) => {
            *terminal_seen = true;
          }
          _ => {}
        }
      }
    }
  }
}

fn drive<Ro: Role>(mut conn: Connection<FuzzInstant, Ro>, flags: u8, cut_byte: u8, wire: &[u8]) {
  let mut terminal_seen = false;
  let split_mode = (flags >> 2) & 0x03;
  if split_mode == 0 {
    feed_chunk(&mut conn, wire, false, &mut terminal_seen);
  } else {
    let cut = if (flags & 0x10) != 0 {
      (wire.len().saturating_mul(usize::from(cut_byte))) / 255
    } else {
      usize::from(cut_byte) % (wire.len() + 1)
    };
    let (head, tail) = wire.split_at(cut);
    match split_mode {
      1 => {
        feed_chunk(&mut conn, head, false, &mut terminal_seen);
        feed_chunk(&mut conn, tail, false, &mut terminal_seen);
      }
      2 => {
        feed_chunk(&mut conn, head, false, &mut terminal_seen);
        feed_chunk(&mut conn, tail, true, &mut terminal_seen);
      }
      _ => {
        feed_chunk(&mut conn, head, true, &mut terminal_seen);
        feed_chunk(&mut conn, tail, false, &mut terminal_seen);
      }
    }
  }

  let mut out = [0u8; 256];
  while let Ok(Some(_)) = conn.poll_transmit(FuzzInstant(0), &mut out) {}
}

fuzz_target!(|data: &[u8]| {
  let [flags, max_lo, max_hi, cut_byte, wire @ ..] = data else {
    return;
  };
  let is_client = (flags & 0x01) != 0;
  let no_context_takeover = (flags & 0x02) != 0;
  let max_message_size = u64::from(u16::from_le_bytes([*max_lo, *max_hi]));

  let negotiated = negotiated_deflate(no_context_takeover);
  let config = ConnectionConfig::new().with_max_message_size(max_message_size);

  if is_client {
    let conn = Connection::new(&negotiated, config, Client::new(ZeroRng), FuzzInstant(0));
    drive(conn, *flags, *cut_byte, wire);
  } else {
    let conn = Connection::new(&negotiated, config, Server::new(), FuzzInstant(0));
    drive(conn, *flags, *cut_byte, wire);
  }
});
