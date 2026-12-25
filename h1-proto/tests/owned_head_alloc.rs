#![cfg(any(feature = "std", feature = "alloc", feature = "no-atomic"))]
#![deny(unsafe_op_in_unsafe_fn)]

use core::{
  alloc::{AllocError, Allocator, Layout},
  cell::{Cell, RefCell, UnsafeCell},
  ptr::NonNull,
};
use std::alloc::Global;

use h1_proto::{
  BodyPlan, Client, Connection, General, HeadBinding, HeadView, HeaderSlots, Item, MAX_HEAD_BYTES,
  OwnedHead, RequestLine, Server, ServerTunnelRequest, Target, Tunnel,
};

/// Deliberately derives neither `Debug`, `Clone` nor `PartialEq`, so holding
/// `OwnedHead<CountingAlloc>` and `OwnedHead<&CountingAlloc>` also checks that
/// `OwnedHead::view` and `Debug for OwnedHead` impose no extra bounds on `A`.
struct CountingAlloc {
  allocations: Cell<usize>,
  deallocations: Cell<usize>,
  grows: Cell<usize>,
  shrinks: Cell<usize>,
  live_blocks: Cell<usize>,
  live_bytes: Cell<usize>,
  requests: RefCell<Vec<Layout>>,
  refuse_at: Option<usize>,
}

impl CountingAlloc {
  fn new() -> Self {
    Self {
      allocations: Cell::new(0),
      deallocations: Cell::new(0),
      grows: Cell::new(0),
      shrinks: Cell::new(0),
      live_blocks: Cell::new(0),
      live_bytes: Cell::new(0),
      requests: RefCell::new(Vec::new()),
      refuse_at: None,
    }
  }

  fn refusing_at(index: usize) -> Self {
    Self {
      refuse_at: Some(index),
      ..Self::new()
    }
  }

  fn requests(&self) -> Vec<Layout> {
    self.requests.borrow().clone()
  }
}

// SAFETY: Delegates every allocation and deallocation directly to `Global` with
// identical pointers and layouts, refusing only before `Global::allocate` runs.
unsafe impl Allocator for CountingAlloc {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    let call = self.allocations.get();
    self.allocations.set(call + 1);
    self.requests.borrow_mut().push(layout);
    if self.refuse_at == Some(call) {
      return Err(AllocError);
    }
    let block = Global.allocate(layout)?;
    self.live_blocks.set(self.live_blocks.get() + 1);
    self.live_bytes.set(self.live_bytes.get() + layout.size());
    Ok(block)
  }

  unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
    self.deallocations.set(self.deallocations.get() + 1);
    assert!(
      self.live_blocks.get() > 0,
      "deallocate with no live blocks remaining"
    );
    self.live_blocks.set(self.live_blocks.get() - 1);
    self.live_bytes.set(self.live_bytes.get() - layout.size());
    // SAFETY: `ptr` and `layout` came from `Self::allocate`, which delegated to `Global`.
    unsafe { Global.deallocate(ptr, layout) };
  }

  unsafe fn grow(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    self.grows.set(self.grows.get() + 1);
    // SAFETY: Forwarded unchanged to `Global`.
    let block = unsafe { Global.grow(ptr, old_layout, new_layout)? };
    self
      .live_bytes
      .set(self.live_bytes.get() - old_layout.size() + new_layout.size());
    Ok(block)
  }

  unsafe fn shrink(
    &self,
    ptr: NonNull<u8>,
    old_layout: Layout,
    new_layout: Layout,
  ) -> Result<NonNull<[u8]>, AllocError> {
    self.shrinks.set(self.shrinks.get() + 1);
    // SAFETY: Forwarded unchanged to `Global`.
    let block = unsafe { Global.shrink(ptr, old_layout, new_layout)? };
    self
      .live_bytes
      .set(self.live_bytes.get() - old_layout.size() + new_layout.size());
    Ok(block)
  }
}

/// Fixed-capacity bump arena backed by an inline byte array rather than `Global`.
struct BumpArena<const CAP: usize> {
  storage: UnsafeCell<[u8; CAP]>,
  offset: Cell<usize>,
  allocations: Cell<usize>,
  live: RefCell<Vec<(usize, Layout)>>,
}

impl<const CAP: usize> BumpArena<CAP> {
  fn new() -> Self {
    Self {
      storage: UnsafeCell::new([0u8; CAP]),
      offset: Cell::new(0),
      allocations: Cell::new(0),
      live: RefCell::new(Vec::new()),
    }
  }

  fn allocations(&self) -> usize {
    self.allocations.get()
  }

  fn live_blocks(&self) -> usize {
    self.live.borrow().len()
  }
}

// SAFETY: Hands out non-overlapping aligned slices within `self.storage` that
// remain valid for the lifetime of `&self`, and verifies deallocations against
// its live ledger without reusing offsets while live blocks exist.
unsafe impl<const CAP: usize> Allocator for BumpArena<CAP> {
  fn allocate(&self, layout: Layout) -> Result<NonNull<[u8]>, AllocError> {
    self.allocations.set(self.allocations.get() + 1);
    let base = self.storage.get().cast::<u8>();
    let current = self.offset.get();
    let base_addr = base.addr();
    let aligned_addr = base_addr
      .checked_add(current)
      .ok_or(AllocError)?
      .checked_add(layout.align() - 1)
      .ok_or(AllocError)?
      & !(layout.align() - 1);
    let start = aligned_addr - base_addr;
    let end = start.checked_add(layout.size()).ok_or(AllocError)?;
    if end > CAP {
      return Err(AllocError);
    }
    self.offset.set(end);
    // SAFETY: `start..end` lies within `0..CAP` of `self.storage` and is never
    // handed out again because `self.offset` strictly advances.
    let ptr = unsafe { NonNull::new_unchecked(base.add(start)) };
    self.live.borrow_mut().push((ptr.addr().get(), layout));
    Ok(NonNull::slice_from_raw_parts(ptr, layout.size()))
  }

  unsafe fn deallocate(&self, ptr: NonNull<u8>, layout: Layout) {
    let mut live = self.live.borrow_mut();
    let pos = live
      .iter()
      .position(|&(addr, recorded)| addr == ptr.addr().get() && recorded == layout)
      .expect("deallocated block must belong to this arena with matching layout");
    live.swap_remove(pos);
  }
}

fn assert_views_equal(expected: HeadView<'_>, actual: HeadView<'_>) {
  assert_eq!(actual.field_count(), expected.field_count());
  match (actual.request_line(), expected.request_line()) {
    (None, None) => {}
    (Some(got), Some(want)) => {
      let RequestLine {
        method,
        target,
        version,
      } = want;
      assert_eq!(got.method, method);
      assert_eq!(got.target, target);
      assert_eq!(got.version, version);
    }
    (got, want) => panic!("request_line mismatch: {got:?} vs {want:?}"),
  }

  let expected_headers: Vec<(&str, &[u8])> = expected.headers().collect();
  let actual_headers: Vec<(&str, &[u8])> = actual.headers().collect();
  assert_eq!(actual_headers, expected_headers);

  for &(name, _) in &expected_headers {
    assert_eq!(actual.header(name), expected.header(name));
    let upper = name.to_ascii_uppercase();
    let lower = name.to_ascii_lowercase();
    assert_eq!(actual.header(&upper), expected.header(&upper));
    assert_eq!(actual.header(&lower), expected.header(&lower));
    assert!(actual.header_all(name).eq(expected.header_all(name)));
    assert!(actual.header_all(&upper).eq(expected.header_all(&upper)));
  }
  assert_eq!(actual.header("x-not-present"), None);
  assert_eq!(format!("{actual:?}"), format!("{expected:?}"));
}

#[test]
fn to_owned_in_makes_one_request_for_the_exact_block_length() {
  let short = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n".to_vec();
  let multi = b"POST /upload?part=1 HTTP/1.1\r\nHost: example.com\r\nX-Tag: alpha\r\nx-tag: beta\r\nX-Obs: caf\xC3\xA9\xFF\r\nContent-Length: 0\r\n\r\n".to_vec();

  const TAIL: &[u8] = b"\r\nHost: max.example\r\nContent-Length: 0\r\n\r\n";
  let mut at_max = Vec::from(&b"GET /big HTTP/1.1\r\nX-Pad: "[..]);
  at_max.resize(MAX_HEAD_BYTES - TAIL.len(), b'x');
  at_max.extend_from_slice(TAIL);
  assert_eq!(at_max.len(), MAX_HEAD_BYTES);

  for raw in [&short, &multi, &at_max] {
    let mut conn = Connection::<Server, General>::new();
    let alloc = CountingAlloc::new();
    let owned = {
      let mut items = conn.handle(raw);
      let Some(Item::Head { view, .. }) = items.next().unwrap() else {
        panic!("expected scanned request head");
      };
      let copied = view.to_owned_in(&alloc).expect("allocation succeeds");
      assert_views_equal(view, copied.view());
      copied
    };

    assert_eq!(alloc.allocations.get(), 1);
    assert_eq!(alloc.grows.get(), 0);
    assert_eq!(alloc.shrinks.get(), 0);
    assert_eq!(alloc.deallocations.get(), 0);
    assert_eq!(alloc.live_blocks.get(), 1);
    assert_eq!(alloc.live_bytes.get(), raw.len());
    assert_eq!(
      alloc.requests(),
      [Layout::from_size_align(raw.len(), 1).unwrap()]
    );
    assert!(conn.head_is_current(&owned.view()));

    drop(owned);
    assert_eq!(alloc.deallocations.get(), 1);
    assert_eq!(alloc.live_blocks.get(), 0);
    assert_eq!(alloc.live_bytes.get(), 0);
  }

  // Owned allocator value with no `Debug` or `Clone` impl: `view()` and `Debug`
  // on `OwnedHead<CountingAlloc>` work without extra bounds on `A`, and secrets
  // remain withheld.
  let secret_req =
    b"GET /secret HTTP/1.1\r\nHost: example.com\r\nAuthorization: Bearer top-secret-token\r\n\r\n";
  let mut conn = Connection::<Server, General>::new();
  let mut items = conn.handle(secret_req);
  let Some(Item::Head { view, .. }) = items.next().unwrap() else {
    panic!("expected request head");
  };
  let owned_by_val: OwnedHead<CountingAlloc> = view
    .to_owned_in(CountingAlloc::new())
    .expect("allocation succeeds");
  let rendered = format!("{owned_by_val:?}");
  assert!(!rendered.contains("top-secret-token"));
  assert_eq!(
    rendered,
    format!(
      "OwnedHead {{ block_len: {}, field_count: 2, .. }}",
      secret_req.len()
    )
  );
  assert_views_equal(view, owned_by_val.view());
}

#[test]
fn to_owned_in_refusal_changes_nothing() {
  let req = b"GET /items HTTP/1.1\r\nHost: example.com\r\nAccept: application/json\r\n\r\n";
  let mut conn = Connection::<Server, General>::new();
  let working = BumpArena::<256>::new();
  let owned = {
    let mut items = conn.handle(req);
    let Some(Item::Head { view, .. }) = items.next().unwrap() else {
      panic!("expected request head");
    };

    let failing = CountingAlloc::refusing_at(0);
    let err = view
      .to_owned_in(&failing)
      .expect_err("refusing allocator must return AllocError");
    assert_eq!(err, AllocError);
    assert_eq!(failing.allocations.get(), 1);
    assert_eq!(failing.deallocations.get(), 0);
    assert_eq!(failing.live_blocks.get(), 0);
    assert_eq!(
      failing.requests(),
      [Layout::from_size_align(req.len(), 1).unwrap()]
    );

    // Also fails cleanly when an arena simply lacks enough remaining bytes.
    let tiny_arena = BumpArena::<16>::new();
    assert_eq!(view.to_owned_in(&tiny_arena).unwrap_err(), AllocError);
    assert_eq!(tiny_arena.live_blocks(), 0);

    // Nothing on `view` or `conn` changed: every accessor and binding check still holds,
    // and a subsequent copy into a sufficiently sized arena succeeds.
    assert_eq!(view.field_count(), 2);
    assert_eq!(view.header("host"), Some(b"example.com".as_slice()));
    assert_eq!(view.header("accept"), Some(b"application/json".as_slice()));
    let owned = view.to_owned_in(&working).expect("working arena succeeds");
    assert_views_equal(view, owned.view());
    owned
  };
  assert!(conn.head_is_current(&owned.view()));

  // Same guarantee on a tunnel upgrade head and `head_binding`.
  let upgrade =
    b"GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
  let mut tunnel = Connection::<Server, Tunnel>::new();
  let ServerTunnelRequest::Upgrade { head, .. } = tunnel.handle_request(upgrade).unwrap() else {
    panic!("expected upgrade request");
  };
  let failing_tunnel = CountingAlloc::refusing_at(0);
  assert_eq!(head.to_owned_in(&failing_tunnel).unwrap_err(), AllocError);
  assert_eq!(failing_tunnel.live_blocks.get(), 0);
  assert_eq!(tunnel.head_binding(&head), HeadBinding::Matches);

  let owned_upgrade = head.to_owned_in(&working).expect("working arena succeeds");
  assert_views_equal(head, owned_upgrade.view());
  assert_eq!(
    tunnel.head_binding(&owned_upgrade.view()),
    HeadBinding::Matches
  );
}

#[test]
fn arena_copy_views_equal_the_original() {
  let arena = BumpArena::<32768>::new();

  // 1. Server General head scanned via `handle_into` with `HeaderSlots`, including
  // repeated fields, OWS, case-insensitivity, and `obs-text`, followed by a second
  // pipelined request to check exchange identity (`head_is_current`).
  let first_raw = b"GET /chat?room=general HTTP/1.1\r\nHost: example.com\r\nX-Multi: one\r\nX-Raw: \t caf\xC3\xA9\x80 \r\nx-multi: two\r\n\r\n";
  let second_raw = b"GET /chat?room=general HTTP/1.1\r\nHost: example.com\r\nX-Multi: one\r\nX-Raw: \t caf\xC3\xA9\x80 \r\nx-multi: two\r\n\r\n";

  let mut server = Connection::<Server, General>::new();
  let owned_first: OwnedHead<&BumpArena<32768>> = {
    let mut wire = first_raw.to_vec();
    let mut slots = HeaderSlots::<16>::new();
    let copy = {
      let mut items = server.handle_into(&wire, &mut slots);
      let Some(Item::Head { view, .. }) = items.next().unwrap() else {
        panic!("expected first request head");
      };
      let copy = view.to_owned_in(&arena).expect("arena copy succeeds");
      assert_views_equal(view, copy.view());
      while items.next().unwrap().is_some() {}
      copy
    };
    // Clobber the original input buffer before both `wire` and `slots` go out of
    // scope so the arena copy is proven independent of both.
    wire.fill(0xAA);
    copy
  };
  assert_eq!(arena.allocations(), 1);
  assert_eq!(arena.live_blocks(), 1);
  assert!(server.head_is_current(&owned_first.view()));

  assert_eq!(
    owned_first.view().header("x-raw"),
    Some(b"caf\xC3\xA9\x80".as_slice())
  );
  let multi_vals: Vec<&[u8]> = owned_first.view().header_all("X-MULTI").collect();
  assert_eq!(multi_vals, [b"one".as_slice(), b"two".as_slice()]);

  // Cloning `OwnedHead<&BumpArena>` allocates one more block in the same arena.
  let cloned_first = owned_first.clone();
  assert_eq!(arena.allocations(), 2);
  assert_eq!(arena.live_blocks(), 2);
  assert_views_equal(owned_first.view(), cloned_first.view());

  // Answer the first exchange and feed an identical second request: `owned_first`
  // keeps exchange 1, so `head_is_current` distinguishes it from exchange 2.
  let mut out = [0u8; 256];
  let resp_headers = [("Content-Length", b"0".as_slice())];
  let _ = server
    .send_response(200, b"OK", &resp_headers[..], BodyPlan::None, &mut out)
    .unwrap();

  let owned_second = {
    let mut items = server.handle(second_raw);
    let Some(Item::Head { view, .. }) = items.next().unwrap() else {
      panic!("expected second request head");
    };
    let copy = view.to_owned_in(&arena).expect("arena copy succeeds");
    assert_views_equal(view, copy.view());
    copy
  };
  assert!(!server.head_is_current(&owned_first.view()));
  assert!(server.head_is_current(&owned_second.view()));

  // 2. Client General response head (where `request_line()` is `None`).
  let mut client = Connection::<Client, General>::new();
  let target = Target::Origin {
    path_and_query: "/status",
  };
  let req_headers = [("Host", b"example.com".as_slice())];
  let _ = client
    .open_request("GET", &target, &req_headers[..], BodyPlan::None, &mut out)
    .unwrap();

  let resp_raw = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Server: fulmar\r\n\r\n";
  let owned_resp = {
    let mut items = client.handle(resp_raw);
    let Some(Item::Head { view, .. }) = items.next().unwrap() else {
      panic!("expected response head");
    };
    assert!(view.request_line().is_none());
    let copy = view.to_owned_in(&arena).expect("arena copy succeeds");
    assert_views_equal(view, copy.view());
    copy
  };
  assert!(owned_resp.view().request_line().is_none());
  assert_eq!(
    owned_resp.view().header("x-server"),
    Some(b"fulmar".as_slice())
  );

  // 3. `From<HeadView<'_>> for OwnedHead` continues to build `OwnedHead<Global>`.
  let default_owned: OwnedHead = OwnedHead::from(owned_resp.view());
  assert_views_equal(owned_resp.view(), default_owned.view());

  drop(owned_resp);
  drop(owned_second);
  drop(cloned_first);
  drop(owned_first);
  assert_eq!(arena.live_blocks(), 0);
}
