//! Fuzz: `Connection<Server, General>` and `Connection<Client, General>` must
//! never panic on arbitrary byte streams (whole or arbitrarily split), and
//! every yielded `HeadView` / `OwnedHead` walk must stay sound under ASan.
#![no_main]

use std::hint::black_box;

use h1_proto::{
  BodyPlan, Client, Connection, General, HeaderSlots, Item, OwnedHead, Server, Target,
};
use libfuzzer_sys::{arbitrary::Unstructured, fuzz_target};

/// Too few for many heads, so that some of them have places and others do not.
type Slots = HeaderSlots<4>;

fn walk_view(view: &h1_proto::HeadView<'_>) {
  let _ = black_box(view.request_line());
  let _ = black_box(view.header("host"));
  let _ = black_box(view.header("content-length"));
  for (name, value) in view.headers() {
    let _ = black_box(
      name
        .bytes()
        .chain(value.iter().copied())
        .fold(0u8, |acc, b| acc.wrapping_add(b)),
    );
  }
  let owned = OwnedHead::from(*view);
  let rebuilt = owned.view();
  assert_eq!(rebuilt.field_count(), view.field_count());
  for (name, value) in rebuilt.headers() {
    let _ = black_box((name.len(), value.len()));
  }
}

fn drive_server(chunks: &[&[u8]], lends_slots: bool) {
  let mut conn = Connection::<Server, General>::new();
  let mut slots = Slots::new();
  let mut buf = Vec::new();
  let mut start = 0usize;
  let mut out = [0u8; 256];
  let answer: &[(&str, &[u8])] = &[("Content-Length", b"0")];

  for chunk in chunks {
    buf.extend_from_slice(chunk);
    for _ in 0..8 {
      let mut errored = false;
      let consumed = {
        let mut items = if lends_slots {
          conn.handle_into(&buf[start..], &mut slots)
        } else {
          conn.handle(&buf[start..])
        };
        loop {
          match items.next() {
            Ok(Some(Item::Head { view, .. })) => walk_view(&view),
            Ok(Some(Item::BodyChunk { data, .. })) => {
              let _ = black_box(data.len());
            }
            Ok(Some(Item::Trailer { name, value, .. })) => {
              let _ = black_box((name.len(), value.len()));
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(_) => {
              errored = true;
              break;
            }
          }
        }
        items.consumed()
      };
      assert!(consumed <= buf.len() - start);
      start += consumed;
      while let Some(ev) = conn.poll_event() {
        let _ = black_box(ev);
      }
      if errored {
        let empty: &[(&str, &[u8])] = &[];
        let _ = conn.send_error_response(400, b"Bad Request", empty, &mut out);
        return;
      }
      if conn.is_awaiting_send() {
        if conn
          .send_response(200, b"OK", answer, BodyPlan::None, &mut out)
          .is_err()
        {
          return;
        }
        continue;
      }
      break;
    }
  }
  let _ = conn.handle_eof();
}

fn drive_client(chunks: &[&[u8]], lends_slots: bool) {
  let mut conn = Connection::<Client, General>::new();
  let mut slots = Slots::new();
  let mut out = [0u8; 128];
  let fields: &[(&str, &[u8])] = &[("Host", b"example.com")];
  let target = Target::Origin {
    path_and_query: "/",
  };
  let _ = conn.open_request("GET", &target, fields, BodyPlan::None, &mut out);

  let mut buf = Vec::new();
  let mut start = 0usize;
  for chunk in chunks {
    buf.extend_from_slice(chunk);
    let mut errored = false;
    let consumed = {
      let mut items = if lends_slots {
        conn.handle_into(&buf[start..], &mut slots)
      } else {
        conn.handle(&buf[start..])
      };
      loop {
        match items.next() {
          Ok(Some(Item::Head { view, .. })) => walk_view(&view),
          Ok(Some(Item::BodyChunk { data, .. })) => {
            let _ = black_box(data.len());
          }
          Ok(Some(Item::Trailer { name, value, .. })) => {
            let _ = black_box((name.len(), value.len()));
          }
          Ok(Some(_)) => {}
          Ok(None) => break,
          Err(_) => {
            errored = true;
            break;
          }
        }
      }
      items.consumed()
    };
    assert!(consumed <= buf.len() - start);
    start += consumed;
    while let Some(ev) = conn.poll_event() {
      let _ = black_box(ev);
    }
    if errored {
      return;
    }
  }
  let _ = conn.handle_eof();
}

fuzz_target!(|data: &[u8]| {
  // Every second input lends slots to the whole feeds, and the others to the split ones.
  let lends_slots = data.len() % 2 == 0;

  // 1) Whole-buffer feeds for both Server and Client roles.
  drive_server(&[data], lends_slots);
  drive_client(&[data], lends_slots);

  // 2) Arbitrary chunked-read splits exercising incremental watermark resumption.
  let mut u = Unstructured::new(data);
  if let (Ok(split_a), Ok(split_b)) = (
    u.int_in_range(0usize..=data.len()),
    u.int_in_range(0usize..=data.len()),
  ) {
    let lo = split_a.min(split_b);
    let hi = split_a.max(split_b);
    let parts = [&data[..lo], &data[lo..hi], &data[hi..]];
    drive_server(&parts, !lends_slots);
    drive_client(&parts, !lends_slots);
  }
});
