//! Proves that `fulmar_h1::engine::ClientConnection` performs zero heap
//! allocations across 100 exchanges of every HTTP/1.1 exchange shape.

use fulmar_h1::engine::{ClientConnection, ClientEvent, FieldList, RequestStart, Target};
use fulmar_proto::{BodyLength, Fields, InputEnd, Limits, Phase, Timeouts};
use std::{
  alloc::{GlobalAlloc, Layout, System},
  cell::Cell,
  time::Instant,
};

thread_local! {
  /// Number of heap allocations performed on this thread while counting is active.
  static COUNT: Cell<Option<usize>> = const { Cell::new(None) };
}

struct Counting;

// SAFETY: every method forwards unchanged to `System` and preserves its layout
// and aliasing guarantees. The thread-local counter performs no allocation so
// it cannot re-enter this allocator.
unsafe impl GlobalAlloc for Counting {
  unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
    count();
    // SAFETY: caller's layout preconditions are forwarded directly to `System`.
    unsafe { System.alloc(layout) }
  }

  unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
    count();
    // SAFETY: caller's layout preconditions are forwarded directly to `System`.
    unsafe { System.alloc_zeroed(layout) }
  }

  unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
    count();
    // SAFETY: caller's pointer and layout preconditions are forwarded directly to `System`.
    unsafe { System.realloc(ptr, layout, new_size) }
  }

  unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
    // SAFETY: caller's pointer and layout preconditions are forwarded directly to `System`.
    unsafe { System.dealloc(ptr, layout) }
  }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn count() {
  let _ = COUNT.try_with(|c| c.set(c.get().map(|n| n + 1)));
}

fn allocations(run: impl FnOnce()) -> usize {
  COUNT.set(Some(0));
  run();
  COUNT.replace(None).unwrap()
}

#[test]
fn the_counter_counts() {
  let mut kept = Vec::new();
  assert_eq!(allocations(|| kept = vec![1u8; 64]), 1);
  assert_eq!(allocations(|| kept.clear()), 0);
}

fn drain_to_end(conn: &mut ClientConnection, now: Instant, wire: &[u8], eof: Option<InputEnd>) {
  let mut rest = wire;
  let mut eof_sent = false;
  loop {
    let step = conn.handle(now, rest).expect("zero-alloc handle");
    let consumed = step.consumed();
    let ev = step.into_event();
    rest = &rest[consumed..];
    match ev {
      Some(ClientEvent::Interim(view)) => for _ in view.fields() {},
      Some(ClientEvent::Response(view)) => {
        for _ in view.fields() {}
        conn.want_body(now);
      }
      Some(ClientEvent::Data(_)) | Some(ClientEvent::Trailer(_)) => {}
      Some(ClientEvent::End) => return,
      Some(ClientEvent::Switched(_)) => panic!("unexpected Switched"),
      Some(_) => panic!("unexpected event"),
      None => {
        if let Some(end) = eof
          && !eof_sent
        {
          conn.handle_eof(now, end);
          eof_sent = true;
        } else {
          panic!("stalled without End");
        }
      }
    }
  }
}

#[test]
fn nothing_allocates() {
  let t0 = Instant::now();
  let limits = Limits::client();
  let timeouts = Timeouts::client();

  // Pre-build a `Fields` collection outside the measured region so we also
  // prove `FieldList::from(&Fields)` allocates nothing on the wire path.
  let mut prebuilt_fields = Fields::new();
  prebuilt_fields.append("x-client", b"fulmar").unwrap();
  prebuilt_fields.append("accept", b"*/*").unwrap();
  let mut prebuilt_trailers = Fields::new();
  prebuilt_trailers.append("x-digest", b"deadbeef").unwrap();

  let mut out = [0u8; 512];

  // 1. 100 plain keep-alive GET exchanges on one connection.
  let blocks = allocations(|| {
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nX-Id: 1\r\n\r\nhello";
    for _ in 0..100 {
      let start = RequestStart::new(
        "GET",
        Target::Origin {
          path_and_query: "/get",
        },
      )
      .with_host("example.com")
      .with_fields(FieldList::from(&prebuilt_fields));
      let n = conn.send_request(t0, start, &mut out).unwrap();
      conn.handle_sent(t0, n, 0, true);
      drain_to_end(&mut conn, t0, resp, None);
      assert!(conn.is_reusable());
    }
  });
  assert_eq!(blocks, 0, "plain GET allocated {blocks} times");

  // 2. 100 POST exchanges with counted request body and counted response body.
  let blocks = allocations(|| {
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let resp = b"HTTP/1.1 201 Created\r\nContent-Length: 2\r\n\r\nok";
    for _ in 0..100 {
      let start = RequestStart::new(
        "POST",
        Target::Origin {
          path_and_query: "/counted",
        },
      )
      .with_host("example.com")
      .with_body(BodyLength::Exact(16));
      let n = conn.send_request(t0, start, &mut out).unwrap();
      conn.handle_sent(t0, n, 0, true);
      let framing = conn.frame_data(16, &mut out).unwrap();
      assert_eq!(framing.prefix, 0);
      let fin = conn.finish(t0, FieldList::default(), &mut out).unwrap();
      assert_eq!(fin, 0);
      conn.handle_sent(t0, 16, 0, true);
      drain_to_end(&mut conn, t0, resp, None);
      assert!(conn.is_reusable());
    }
  });
  assert_eq!(blocks, 0, "counted POST allocated {blocks} times");

  // 3. 100 POST exchanges with chunked request body + trailers and chunked response + trailers.
  let blocks = allocations(|| {
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let resp =
      b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npong\r\n0\r\nX-Sum: 1\r\n\r\n";
    for _ in 0..100 {
      let start = RequestStart::new(
        "POST",
        Target::Origin {
          path_and_query: "/chunked",
        },
      )
      .with_host("example.com")
      .with_body(BodyLength::Unknown)
      .with_trailers(true);
      let n = conn.send_request(t0, start, &mut out).unwrap();
      conn.handle_sent(t0, n, 0, true);
      let framing = conn.frame_data(8, &mut out).unwrap();
      conn.handle_sent(t0, framing.prefix + 8 + framing.suffix.len(), 0, true);
      let fin = conn
        .finish(t0, FieldList::from(&prebuilt_trailers), &mut out)
        .unwrap();
      conn.handle_sent(t0, fin, 0, true);
      drain_to_end(&mut conn, t0, resp, None);
      assert!(conn.is_reusable());
    }
  });
  assert_eq!(blocks, 0, "chunked POST allocated {blocks} times");

  // 4. 100 Expect: 100-continue exchanges (50 with 100, 50 with continue_wait expiry).
  let blocks = allocations(|| {
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
    for i in 0..100 {
      let start = RequestStart::new(
        "POST",
        Target::Origin {
          path_and_query: "/exp",
        },
      )
      .with_host("example.com")
      .with_body(BodyLength::Exact(4))
      .with_expect_continue(true);
      let n = conn.send_request(t0, start, &mut out).unwrap();
      conn.handle_sent(t0, n, 0, true);
      if i % 2 == 0 {
        let step = conn.handle(t0, b"HTTP/1.1 100 Continue\r\n\r\n").unwrap();
        assert!(step.into_event().is_none());
      } else {
        let due = conn.deadline().unwrap();
        assert_eq!(conn.handle_timeout(due), Some(Phase::Continue));
      }
      let _ = conn.frame_data(4, &mut out).unwrap();
      let _ = conn.finish(t0, FieldList::default(), &mut out).unwrap();
      conn.handle_sent(t0, 4, 0, true);
      drain_to_end(&mut conn, t0, resp, None);
      assert!(conn.is_reusable());
    }
  });
  assert_eq!(blocks, 0, "expect-continue allocated {blocks} times");

  // 5. 100 exchanges with 103 Early Hints interims before 200 OK.
  let blocks = allocations(|| {
    let mut conn = ClientConnection::new(&limits, &timeouts);
    let resp = b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    for _ in 0..100 {
      let start = RequestStart::new(
        "GET",
        Target::Origin {
          path_and_query: "/hints",
        },
      )
      .with_host("example.com");
      let n = conn.send_request(t0, start, &mut out).unwrap();
      conn.handle_sent(t0, n, 0, true);
      drain_to_end(&mut conn, t0, resp, None);
      assert!(conn.is_reusable());
    }
  });
  assert_eq!(blocks, 0, "interims allocated {blocks} times");

  // 6. 100 close-delimited responses (fresh connection each time).
  let blocks = allocations(|| {
    let resp = b"HTTP/1.1 200 OK\r\n\r\nclose-delimited-body";
    for _ in 0..100 {
      let mut conn = ClientConnection::new(&limits, &timeouts);
      let start = RequestStart::new(
        "GET",
        Target::Origin {
          path_and_query: "/close",
        },
      )
      .with_host("example.com");
      let n = conn.send_request(t0, start, &mut out).unwrap();
      conn.handle_sent(t0, n, 0, true);
      drain_to_end(&mut conn, t0, resp, Some(InputEnd::Clean));
      assert!(!conn.is_reusable());
    }
  });
  assert_eq!(blocks, 0, "close-delimited allocated {blocks} times");

  // 7. 100 upgrade handovers (101 Switching Protocols).
  let blocks = allocations(|| {
    let resp =
      b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n\x81\x00";
    for _ in 0..100 {
      let mut conn = ClientConnection::new(&limits, &timeouts);
      let start = RequestStart::new(
        "GET",
        Target::Origin {
          path_and_query: "/ws",
        },
      )
      .with_host("example.com")
      .with_upgrade("websocket");
      let n = conn.send_request(t0, start, &mut out).unwrap();
      conn.handle_sent(t0, n, 0, true);
      let step = conn.handle(t0, resp).unwrap();
      assert!(matches!(step.into_event(), Some(ClientEvent::Switched(_))));
    }
  });
  assert_eq!(blocks, 0, "upgrade 101 allocated {blocks} times");

  // 8. 100 Connection: close + Transfer-Encoding: chunked responses
  //    (exercises the cold close-vs-chunked classification path too).
  let blocks = allocations(|| {
    let resp =
      b"HTTP/1.1 200 OK\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n";
    for _ in 0..100 {
      let mut conn = ClientConnection::new(&limits, &timeouts);
      let start = RequestStart::new(
        "GET",
        Target::Origin {
          path_and_query: "/cc",
        },
      )
      .with_host("example.com");
      let n = conn.send_request(t0, start, &mut out).unwrap();
      conn.handle_sent(t0, n, 0, true);
      drain_to_end(&mut conn, t0, resp, None);
      assert!(!conn.is_reusable());
    }
  });
  assert_eq!(blocks, 0, "close+chunked allocated {blocks} times");
}
