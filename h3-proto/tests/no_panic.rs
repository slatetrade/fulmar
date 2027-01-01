//! Link-time panic-freedom verification for the crate's core hot paths.
//!
//! The crate's panic-freedom is a *production* guarantee enforced statically by
//! the clippy lint wall (`unwrap_used`, `indexing_slicing`,
//! `arithmetic_side_effects`, …) in `lib.rs`. That wall is necessary but not
//! sufficient: a lint-clean expression can still lower to a panicking branch
//! (slice bounds the optimizer cannot prove away, `core` intrinsics). This test
//! adds the *sufficient* half — it wraps the crate's hot **leaf** primitives
//! in [`no_panic::no_panic`] shims and a `#[test]` that calls each, so that
//! building the test binary in **release** forces the linker to materialize
//! their code. If a shim contains a reachable panic, the link fails with a
//! `no-panic` error naming the symbol.
//!
//! Coverage: `varint::decode`, `frame::decode_header` and the GOAWAY payload
//! decoder are each link-checked via `#[no_panic]` shims — they are `#[inline]`,
//! so they inline into the shim where `no-panic` can see the whole body across
//! the crate boundary.
//! `qpack::decode_field_section_into` is exercised as a **smoke test only**
//! (NOT link-checked): its call tree (field-line parser → Huffman decoder →
//! scratch materializer) is too deep to inline into a single shim across the
//! crate boundary, preventing `no-panic` from seeing the full body; its
//! panic-freedom is enforced by the crate-wide clippy lint wall
//! (`unwrap_used` / `indexing_slicing` / `arithmetic_side_effects` / …) +
//! fuzzing. The full `Connection::handle_stream` + drain step is similarly
//! exercised but NOT link-checked, for the same reason.
//!
//! # Every argument goes through `black_box`
//!
//! Not a style choice — without it this file proves NOTHING about the branches
//! its literals do not take. A shim called only with compile-time constants is
//! constant-folded by LLVM before `no-panic`'s guard is evaluated: the body is
//! instantiated over those literals rather than over unknown input, every
//! branch they cannot reach is pruned as dead, and the symbol whose presence
//! would fail the link is never emitted for it. The shim then "passes"
//! whatever those branches do.
//!
//! MEASURED on this crate rather than assumed. With the call sites below still
//! carrying bare literals, `frame::decode_header`'s
//! `input.get(n0..).unwrap_or(&[])` — the guarded re-slice between the type
//! varint and the length varint — was replaced by a bare `input[n0..]`, a real
//! panic edge, and the release link stayed CLEAN while the test reported `ok`.
//! Every input written here is a literal whose length LLVM can count against
//! the `n0` it folds out of the first varint, so the bound was proved and
//! `shim_frame_decode` proved nothing about it. With the `black_box` calls
//! below, the same injection reds the link naming `shim_frame_decode`.
//!
//! [`core::hint::black_box`] is what stops that. It hands the optimizer a value
//! it must treat as opaque, so the shim is compiled for real over input it
//! cannot see through, and a reachable panic edge inside it survives to the
//! link. EVERY argument at EVERY call site below is wrapped, the smokes
//! included — a smoke that folded away would stop running the code it is there
//! to run. Two details are load-bearing rather than stylistic:
//!
//! * Slices are wrapped **as slices** (`black_box(bytes.as_slice())`,
//!   `black_box(&mut scratch[..])`), never as arrays. `black_box(&[1, 2, 3])`
//!   hides the pointer and leaves the LENGTH a compile-time constant, which is
//!   the half of a bounds check that matters — and length is exactly what this
//!   crate's varint and frame readers reason about.
//! * A shim whose answer is unused can be deleted whole, taking its body and
//!   its symbol with it, so every call here feeds an assertion.
//!
//! [`the_link_proof_is_not_vacuous`] is the permanent check that this still
//! holds: under the internal `test-no-panic-lie` feature the file grows one
//! shim with a deliberately reachable panic, fed through `black_box` exactly as
//! the real ones are, and BUILDING IT MUST FAIL. CI asserts that failure (see
//! the `no-panic` job), so a future change that disarms the guard — a dropped
//! `black_box`, a `no-panic` release that stops emitting the symbol — turns
//! that step green and reds the build.
//!
//! # This crate's proof runs WITHOUT fat LTO, and what that costs the lie-check
//!
//! `h1-proto`'s and `http-semantics`' steps set
//! `CARGO_PROFILE_RELEASE_LTO=fat`, because their shims call leaves that are
//! not `#[inline]`: without whole-program optimization the linker sees an
//! opaque cross-crate call that might unwind and EVERY shim false-positives.
//! The leaves shimmed here are `#[inline]`, so this test crate compiles
//! them itself and the proof holds without it.
//!
//! What it needs is ONE codegen unit. The guard goes away only where LLVM sees
//! the body of what a shim calls, and it sees no further than the shim's own
//! unit. rustc divides a crate into units by the sizes of its functions, so with
//! the default sixteen a function that grows can move a callee out of the
//! shim's unit, and the link fails without a panic anywhere.
//!
//! What it costs is worth stating, because it lands on the lie-check. There is
//! no second, LTO-shaped reason for the lie build to fail here, so CI's
//! reason-grep is the WHOLE control rather than an extra check on top of one:
//! a lie build that died of a typo, a renamed feature or an unrelated breakage
//! would satisfy "it did not build" while proving nothing — the same vacuity
//! one level up. Matching `no-panic`'s own link-error marker naming `shim_lie`
//! is what separates the two, and it is the only thing that does.
//!
//! # Running it
//!
//! Run it the way CI does. Release is mandatory rather than an optimization:
//! `no-panic` only proves anything once the optimizer has pruned provably-dead
//! panic branches, and in debug the link guard is disabled (see the macro
//! below) and would otherwise false-positive.
//!
//! ```sh
//! export CARGO_PROFILE_RELEASE_CODEGEN_UNITS=1
//! cargo test -p h3-proto --release --features test-no-panic --test no_panic
//!
//! # …and the lie-check, which MUST fail to build:
//! ! cargo test -p h3-proto --release --features test-no-panic-lie --test no_panic
//! ```
#![cfg(feature = "test-no-panic")]

// `no-panic` only proves anything once the optimizer has pruned provably-dead
// panic branches, so the link-time assertion is applied **in release only**
// (`cargo test --release …`). In debug the shims still run — exercising the
// code — but without the link guard, which would otherwise false-positive.
macro_rules! no_panic_shim {
  ($(#[$meta:meta])* fn $name:ident ($($arg:tt)*) $(-> $ret:ty)? $body:block) => {
    $(#[$meta])*
    #[cfg_attr(not(debug_assertions), no_panic::no_panic)]
    // Two things `shim-check`'s artifact half depends on, and neither is an
    // optimization. `#[inline(never)]` keeps the shim a symbol of its own
    // instead of vanishing into the `#[test]` that calls it; the `black_box`
    // around its ANSWER keeps a body the optimizer can prove pure and trivial
    // from being forwarded to its callers and deleted whole. Together they
    // make "this binary defines `no_panic::<shim>`, as a function" mean "this
    // shim was called", which is the question that check asks the linker — and
    // an uncalled shim and a deleted one are otherwise the same silence.
    //
    // Neither weakens what `no-panic` proves. The leaves still inline INTO the
    // body, which is what the fat-LTO steps are for; the body is compiled once,
    // standalone, over input `black_box` keeps opaque, which is the shape this
    // module doc already describes. The measurements behind both, and what
    // reads the symbol, are in `xtask/src/shim_check.rs`.
    #[inline(never)]
    fn $name($($arg)*) $(-> $ret)? {
      ::core::hint::black_box($body)
    }
  };
}

use core::hint::black_box;

use h3_proto::__no_panic_internals::{
  cancel_push_decode, capsule_decode_header, datagram_decode, frame_decode_header, goaway_decode,
  ip_payload_decode, max_push_id_decode, origin_decode_entry, priority_update_split,
  push_promise_split, qpack_decode_field_section_into, udp_payload_decode, varint_decode,
};

// ── varint decode ─────────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`varint::decode`] — the QUIC variable-length integer parser.
  fn shim_varint_decode(input: &[u8]) -> bool {
    varint_decode(input).is_ok()
  }
}

#[test]
fn varint_decode_is_panic_free() {
  // 1-byte varint (tag = 00), at both ends of its range.
  assert!(shim_varint_decode(black_box([0x00].as_slice())));
  assert!(shim_varint_decode(black_box([0x3f].as_slice())));
  // 2-byte varint (tag = 01).
  assert!(shim_varint_decode(black_box([0x40, 0x00].as_slice())));
  // 4-byte varint (tag = 10).
  assert!(shim_varint_decode(black_box(
    [0x80, 0x00, 0x00, 0x00].as_slice()
  )));
  // 8-byte varint (tag = 11), at zero and at the 62-bit maximum.
  assert!(shim_varint_decode(black_box(
    [0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00].as_slice()
  )));
  assert!(shim_varint_decode(black_box(
    [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff].as_slice()
  )));
  // Trailing bytes past the encoding: the reader consumes its own width and
  // leaves the rest to the caller, never reading past it.
  assert!(shim_varint_decode(black_box(
    [0x40, 0x00, 0xff, 0xff].as_slice()
  )));
  // Truncated — must return Err, never panic. One byte short of each of the
  // three multi-byte widths, and empty input.
  assert!(!shim_varint_decode(black_box([0x40].as_slice())));
  assert!(!shim_varint_decode(black_box(
    [0x80, 0x00, 0x00].as_slice()
  )));
  assert!(!shim_varint_decode(black_box(
    [0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00].as_slice()
  )));
  assert!(!shim_varint_decode(black_box([].as_slice())));
}

// ── frame header decode ───────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`frame::decode_header`] — the HTTP/3 frame type+length parser.
  fn shim_frame_decode(buf: &[u8]) -> bool {
    frame_decode_header(buf).is_ok()
  }
}

#[test]
fn frame_decode_is_panic_free() {
  // DATA frame, 5-byte payload: type=0x00 (1 byte), length=5 (1 byte).
  assert!(shim_frame_decode(black_box([0x00, 0x05].as_slice())));
  // HEADERS frame with a 2-byte length varint.
  assert!(shim_frame_decode(black_box([0x01, 0x40, 0x80].as_slice())));
  // A multi-byte TYPE varint, so the re-slice between the two reads is driven
  // at a non-trivial offset rather than always at one byte in.
  assert!(shim_frame_decode(black_box(
    [0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21, 0x05].as_slice()
  )));
  // Both varints at their widest, which is the longest header the grammar
  // admits and the largest offset the re-slice can be asked for.
  assert!(shim_frame_decode(black_box(
    [
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xff
    ]
    .as_slice()
  )));
  // Truncated (length varint incomplete) → Err, never panic.
  assert!(!shim_frame_decode(black_box([0x01, 0x40].as_slice())));
  // A complete type varint and NO length varint at all: the re-slice lands
  // exactly on the end of the input, which is in bounds and empty.
  assert!(!shim_frame_decode(black_box([0x01].as_slice())));
  assert!(!shim_frame_decode(black_box(
    [0xc0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x21].as_slice()
  )));
  // Empty.
  assert!(!shim_frame_decode(black_box([].as_slice())));
}

// ── GOAWAY payload decode ─────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over the GOAWAY payload decoder — the one varint a peer's control
  /// stream GOAWAY carries, which must fill the payload exactly.
  fn shim_goaway_decode(payload: &[u8]) -> bool {
    goaway_decode(payload).is_ok()
  }
}

#[test]
fn goaway_decode_is_panic_free() {
  // One varint that is the whole payload, at each of the four widths — the last
  // the widest stream ID a server can send (2^62-4).
  assert!(shim_goaway_decode(black_box([0x08].as_slice())));
  assert!(shim_goaway_decode(black_box([0x40, 0x40].as_slice())));
  assert!(shim_goaway_decode(black_box(
    [0x80, 0x00, 0x40, 0x00].as_slice()
  )));
  assert!(shim_goaway_decode(black_box(
    [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xfc].as_slice()
  )));
  // Empty, truncated, or with a byte after the varint — Err, never panic.
  assert!(!shim_goaway_decode(black_box([].as_slice())));
  assert!(!shim_goaway_decode(black_box([0x40].as_slice())));
  assert!(!shim_goaway_decode(black_box([0x08, 0x00].as_slice())));
  assert!(!shim_goaway_decode(black_box(
    [0x80, 0x00, 0x00, 0x00, 0x00].as_slice()
  )));
}

// ── ORIGIN entry wire framing decode ─────────────────────────────────────────

no_panic_shim! {
  /// Shim over `origin::decode_origin_entry` — the wire framing parser for one
  /// length-prefixed RFC 9412 `ORIGIN` entry.
  fn shim_origin_decode_entry(input: &[u8]) -> usize {
    match origin_decode_entry(input) {
      Ok((consumed, entry)) => consumed.wrapping_add(entry.len()),
      Err(_) => 0,
    }
  }
}

#[test]
fn origin_decode_entry_is_panic_free() {
  assert_eq!(
    shim_origin_decode_entry(black_box(b"\x00\x05hello".as_slice())),
    12
  );
  assert_eq!(
    shim_origin_decode_entry(black_box(b"\x00\x00".as_slice())),
    2
  );
  assert_eq!(shim_origin_decode_entry(black_box(b"".as_slice())), 0);
  assert_eq!(shim_origin_decode_entry(black_box(b"\x00".as_slice())), 0);
  assert_eq!(
    shim_origin_decode_entry(black_box(b"\xff\xffabc".as_slice())),
    0
  );
}

// ── PRIORITY_UPDATE payload split ────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `frame::split_priority_update` — splits an RFC 9218
  /// `PRIORITY_UPDATE` payload into its element-ID varint and field value.
  fn shim_priority_update_split(payload: &[u8]) -> usize {
    match priority_update_split(payload) {
      Ok((id, rest)) => usize::try_from(id).unwrap_or(0).wrapping_add(rest.len()),
      Err(_) => 0,
    }
  }
}

#[test]
fn priority_update_split_is_panic_free() {
  assert_eq!(
    shim_priority_update_split(black_box(b"\x04u=1, i".as_slice())),
    10
  );
  assert_eq!(
    shim_priority_update_split(black_box(b"\x40\x40".as_slice())),
    64
  );
  assert_eq!(shim_priority_update_split(black_box(b"".as_slice())), 0);
  assert_eq!(
    shim_priority_update_split(black_box(b"\x80\x00".as_slice())),
    0
  );
}

#[test]
fn origin_and_priority_update_smoke_runs_clean() {
  use h3_proto::{frame::decode_priority_update, origin::decode_origin_payload};
  let payload = b"\x00\x13https://example.com";
  let mut count = 0usize;
  for item in decode_origin_payload(black_box(payload.as_slice())) {
    assert!(black_box(item).is_ok());
    count += 1;
  }
  assert_eq!(count, 1);
  assert!(
    decode_priority_update(black_box(false), black_box(b"\x04u=0, i".as_slice()))
      .expect("valid")
      .is_some()
  );
  assert!(
    decode_priority_update(black_box(false), black_box(b"\x04u=1,".as_slice()))
      .expect("ignored")
      .is_none()
  );
}

// ── RFC 9114 Server Push leaf codecs ─────────────────────────────────────────

no_panic_shim! {
  /// Shim over `frame::decode_cancel_push` — RFC 9114 §7.2.3 single-varint payload.
  fn shim_cancel_push_decode(payload: &[u8]) -> usize {
    match cancel_push_decode(payload) {
      Ok(id) => usize::try_from(id).unwrap_or(0).wrapping_add(0x03),
      Err(_) => 0,
    }
  }
}

#[test]
fn cancel_push_decode_is_panic_free() {
  assert_eq!(shim_cancel_push_decode(black_box([0x00].as_slice())), 3);
  assert_eq!(
    shim_cancel_push_decode(black_box([0x40, 0x40].as_slice())),
    67
  );
  assert_eq!(shim_cancel_push_decode(black_box([].as_slice())), 0);
  assert_eq!(shim_cancel_push_decode(black_box([0x40].as_slice())), 0);
  assert_eq!(
    shim_cancel_push_decode(black_box([0x00, 0x01].as_slice())),
    0
  );
}

no_panic_shim! {
  /// Shim over `frame::decode_max_push_id` — RFC 9114 §7.2.7 single-varint payload.
  fn shim_max_push_id_decode(payload: &[u8]) -> usize {
    match max_push_id_decode(payload) {
      Ok(id) => usize::try_from(id).unwrap_or(0).wrapping_add(0x0d),
      Err(_) => 0,
    }
  }
}

#[test]
fn max_push_id_decode_is_panic_free() {
  assert_eq!(shim_max_push_id_decode(black_box([0x05].as_slice())), 18);
  assert_ne!(
    shim_max_push_id_decode(black_box(
      [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff].as_slice()
    )),
    0
  );
  assert_eq!(shim_max_push_id_decode(black_box([].as_slice())), 0);
  assert_eq!(
    shim_max_push_id_decode(black_box([0x80, 0x00].as_slice())),
    0
  );
  assert_eq!(
    shim_max_push_id_decode(black_box([0x05, 0x00].as_slice())),
    0
  );
}

no_panic_shim! {
  /// Shim over `frame::split_push_promise` — splits RFC 9114 §7.2.5 Push ID and field section.
  fn shim_push_promise_split(payload: &[u8]) -> usize {
    match push_promise_split(payload) {
      Ok((id, rest)) => usize::try_from(id)
        .unwrap_or(0)
        .wrapping_add(rest.len())
        .wrapping_add(0x05),
      Err(_) => 0,
    }
  }
}

#[test]
fn push_promise_split_is_panic_free() {
  assert_eq!(
    shim_push_promise_split(black_box([0x02, 0x00, 0x00, 0xd1].as_slice())),
    10
  );
  assert_eq!(
    shim_push_promise_split(black_box([0x40, 0x40].as_slice())),
    69
  );
  assert_eq!(shim_push_promise_split(black_box([].as_slice())), 0);
  assert_eq!(
    shim_push_promise_split(black_box([0x80, 0x00].as_slice())),
    0
  );
}

// ── RFC 9297 HTTP Datagram decode ────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `datagram::decode_http_datagram` — RFC 9297 Quarter Stream ID parser.
  fn shim_datagram_decode(input: &[u8]) -> usize {
    match datagram_decode(input) {
      Ok(d) => usize::try_from(d.stream_id().get()).unwrap_or(0).wrapping_add(d.payload().len()),
      Err(_) => 0,
    }
  }
}

#[test]
fn datagram_decode_is_panic_free() {
  assert_eq!(shim_datagram_decode(black_box(b"\x00hello".as_slice())), 5);
  assert_eq!(shim_datagram_decode(black_box(b"\x01abc".as_slice())), 7);
  assert_eq!(shim_datagram_decode(black_box(b"".as_slice())), 0);
  assert_eq!(shim_datagram_decode(black_box(b"\x40".as_slice())), 0);
  assert_eq!(
    shim_datagram_decode(black_box(
      [0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff].as_slice()
    )),
    0
  );
}

// ── RFC 9297 Capsule header decode ───────────────────────────────────────────

no_panic_shim! {
  /// Shim over `capsule::decode_capsule_header` — RFC 9297 capsule type+length parser.
  fn shim_capsule_decode_header(input: &[u8]) -> usize {
    match capsule_decode_header(input) {
      Ok((n, h)) => n.wrapping_add(usize::try_from(h.length()).unwrap_or(0)),
      Err(_) => 0,
    }
  }
}

#[test]
fn capsule_decode_header_is_panic_free() {
  assert_eq!(
    shim_capsule_decode_header(black_box(b"\x00\x05hello".as_slice())),
    7
  );
  assert_eq!(
    shim_capsule_decode_header(black_box(b"\x40\x40\x40\x80".as_slice())),
    132
  );
  assert_eq!(shim_capsule_decode_header(black_box(b"".as_slice())), 0);
  assert_eq!(shim_capsule_decode_header(black_box(b"\x00".as_slice())), 0);
  assert_eq!(
    shim_capsule_decode_header(black_box(b"\x00\x80\x00".as_slice())),
    0
  );
}

// ── RFC 9298 CONNECT-UDP payload decode ──────────────────────────────────────

no_panic_shim! {
  /// Shim over `connect_udp::decode_udp_payload` — RFC 9298 Context ID parser.
  fn shim_udp_payload_decode(input: &[u8]) -> usize {
    match udp_payload_decode(input) {
      Ok(p) => usize::try_from(p.context_id()).unwrap_or(0).wrapping_add(p.payload().len()),
      Err(_) => 0,
    }
  }
}

#[test]
fn udp_payload_decode_is_panic_free() {
  assert_eq!(
    shim_udp_payload_decode(black_box(b"\x00ping".as_slice())),
    4
  );
  assert_eq!(shim_udp_payload_decode(black_box(b"\x05xy".as_slice())), 7);
  assert_eq!(shim_udp_payload_decode(black_box(b"".as_slice())), 0);
  assert_eq!(shim_udp_payload_decode(black_box(b"\x80".as_slice())), 0);
}

// ── RFC 9484 CONNECT-IP payload decode ───────────────────────────────────────

no_panic_shim! {
  /// Shim over `connect_ip::decode_ip_payload` — RFC 9484 Context ID parser.
  fn shim_ip_payload_decode(input: &[u8]) -> usize {
    match ip_payload_decode(input) {
      Ok(p) => usize::try_from(p.context_id()).unwrap_or(0).wrapping_add(p.payload().len()),
      Err(_) => 0,
    }
  }
}

#[test]
fn ip_payload_decode_is_panic_free() {
  assert_eq!(
    shim_ip_payload_decode(black_box(b"\x00\x45\x00\x00\x14".as_slice())),
    4
  );
  assert_eq!(shim_ip_payload_decode(black_box(b"\x02ab".as_slice())), 4);
  assert_eq!(shim_ip_payload_decode(black_box(b"".as_slice())), 0);
  assert_eq!(shim_ip_payload_decode(black_box(b"\xc0\x00".as_slice())), 0);
}

#[test]
fn datagrams_capsule_connect_udp_and_ip_smoke_runs_clean() {
  use core::net::{IpAddr, Ipv4Addr};
  use h3_proto::{
    capsule::{CapsuleDecoder, encode_datagram_capsule, parse_capsule_protocol},
    connect_ip::{AssignedAddress, decode_address_assign, encode_address_assign},
    connect_udp::{parse_well_known_masque_udp_path, validate_connect_udp_request},
  };
  assert_eq!(
    parse_capsule_protocol(black_box(b"?1".as_slice())),
    Ok(true)
  );
  let mut wire = [0u8; 32];
  let n = encode_datagram_capsule(black_box(b"\x00ok".as_slice()), black_box(&mut wire[..]))
    .expect("encode capsule");
  let mut buf = [0u8; 32];
  let mut dec = CapsuleDecoder::with_buffer(black_box(&mut buf[..]));
  let mut saw = false;
  {
    let mut items = dec.feed(black_box(&wire[..n]));
    while let Some(item) = items.next().expect("feed") {
      let c = item.as_capsule().expect("capsule");
      assert!(c.is_datagram());
      saw = true;
    }
  }
  assert!(saw);
  assert!(dec.fin().is_ok());

  assert_eq!(
    parse_well_known_masque_udp_path(black_box("/.well-known/masque/udp/192.0.2.1/443/")),
    Ok(("192.0.2.1", 443))
  );
  let req = [
    (":method", "CONNECT"),
    (":protocol", "connect-udp"),
    (":scheme", "https"),
    (":authority", "proxy.example"),
    (":path", "/.well-known/masque/udp/192.0.2.1/443/"),
    ("capsule-protocol", "?1"),
  ];
  assert!(validate_connect_udp_request(black_box(req)).is_ok());

  let assign = AssignedAddress::new(1, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)), 24).unwrap();
  let mut abuf = [0u8; 32];
  let an = encode_address_assign([assign], black_box(&mut abuf[..])).unwrap();
  let mut iter = decode_address_assign(black_box(&abuf[..an])).expect("decode assign");
  assert_eq!(iter.next(), Some(assign));
  assert_eq!(iter.next(), None);
}

// ── QPACK decode ─────────────────────────────────────────────────────────────
//
// NOTE — the QPACK path is NOT wrapped in `#[no_panic]`. `qpack_decode_field_section_into`
// calls through the field-line parser, Huffman decoder, and scratch-buffer
// materializer — a call tree whose depth prevents full inlining into a single
// shim. Its panic-freedom is held by the crate-wide clippy lint wall
// (`unwrap_used` / `indexing_slicing` / `arithmetic_side_effects` / … in
// `lib.rs`), transitively covering exactly these functions. The smoke below
// still *runs* the path in release so any panic would surface as a test failure
// — which is why its input AND its scratch buffer go through `black_box`: a
// smoke folded away would stop running the code it is here to run, and a
// scratch buffer whose length stayed a constant would let the materializer's
// capacity checks be proved rather than executed.

fn qpack_decode_run(input: &[u8]) -> bool {
  let mut scratch = [0u8; 256];
  match qpack_decode_field_section_into(black_box(input), black_box(&mut scratch[..])) {
    Err(_) => true, // prefix error is not a panic
    Ok(mut lines) => loop {
      match lines.next() {
        Ok(None) => break true,
        Ok(Some(_)) => {}
        Err(_) => break true, // decode error is not a panic
      }
    },
  }
}

#[test]
fn qpack_decode_runs_clean() {
  // Valid 2-byte prefix (RIC=0, base=0) followed by an indexed static-table
  // entry for ":method: GET" (index 17, 1 byte: 0xd1 = 0x80 | 0x51).
  assert!(qpack_decode_run(black_box([0x00, 0x00, 0xd1].as_slice())));
  // Just the prefix, no field lines.
  assert!(qpack_decode_run(black_box([0x00, 0x00].as_slice())));
  // Truncated prefix — Err, never panics.
  assert!(qpack_decode_run(black_box([0x00].as_slice())));
  // Empty — Err (truncated prefix), never panics.
  assert!(qpack_decode_run(black_box([].as_slice())));
  // Dynamic-table reference in prefix (RIC != 0) — Err, never panics.
  assert!(qpack_decode_run(black_box([0x01, 0x00].as_slice())));
  // Garbage bytes — any outcome is OK as long as no panic.
  assert!(qpack_decode_run(black_box(
    [0xff, 0xfe, 0xfd, 0xfc].as_slice()
  )));
}

// ── semantic validator ────────────────────────────────────────────────────────
//
// NOTE — `validate::validate` is NOT wrapped in `#[no_panic]`. It scans a
// (lending) decoded field section, so its call tree fans through the QPACK
// field-line iterator (the same too-deep-to-inline tree as the QPACK smoke
// above). Its panic-freedom is held by the crate-wide clippy lint wall in
// `lib.rs`; this smoke still *runs* the validator in release so any panic would
// surface as a test failure. `validate` is a public free function, so the test
// calls it directly (no `__no_panic_internals` forwarder needed).

#[test]
fn validate_runs_clean() {
  use h3_proto::{MessageKind, qpack::decode_field_section_into, validate::validate};
  // Valid 2-byte prefix (RIC=0, base=0) + indexed static entry 17 = ":method: GET".
  let bytes: &[u8] = &[0x00, 0x00, 0xd1];
  let mut scratch = [0u8; 256];
  if let Ok(mut hs) = decode_field_section_into(black_box(bytes), black_box(&mut scratch[..])) {
    // The verdict is wrapped as well as the inputs: a result that is dropped
    // lets the whole call be deleted, and a deleted call runs nothing.
    black_box(validate(black_box(MessageKind::Request), &mut hs).is_ok());
  }
}

// ── connection handle + drain (client role) ───────────────────────────────────

/// One full receive step: `handle_stream` → drain frames → drain transmits
/// → drain events.
///
/// NOTE — this path is NOT wrapped in `#[no_panic]`. The call tree fans out
/// across the whole receive/transmit FSM; its panic-freedom is held by the
/// crate-wide clippy lint wall (`unwrap_used` / `indexing_slicing` /
/// `arithmetic_side_effects` / … in `lib.rs`), transitively covering exactly
/// these functions. This smoke still *runs* the path in release so any panic
/// would surface as a test failure — which is why its arguments go through
/// `black_box` at the call sites below.
fn handle_step(
  conn: &mut h3_proto::Connection<h3_proto::Client>,
  bytes: &[u8],
  scratch: &mut [u8],
) -> bool {
  use h3_proto::event::{StreamId, StreamRole};
  // Ensure the request stream is registered.
  conn.provide_stream(StreamRole::Request, StreamId::new(0));
  match conn.handle_stream(StreamId::new(0), bytes, scratch) {
    Err(_) => return true, // protocol error, not a panic
    Ok(mut frames) => loop {
      match frames.next() {
        Ok(None) => break,
        Ok(Some(_)) => {}
        Err(_) => return true,
      }
    },
  }
  while conn.poll_transmit().is_some() {}
  while conn.poll_event().is_some() {}
  true
}

#[test]
fn connection_handle_step_runs_clean() {
  use h3_proto::Connection;
  let mut conn = Connection::<h3_proto::Client>::new(h3_proto::Limits::new());
  let mut scratch = [0u8; 4096];

  // Arbitrary bytes: a partial HEADERS frame header (type=0x01, length=5).
  assert!(handle_step(
    black_box(&mut conn),
    black_box([0x01, 0x05].as_slice()),
    black_box(&mut scratch[..])
  ));
  // Empty — must not panic.
  assert!(handle_step(
    black_box(&mut conn),
    black_box([].as_slice()),
    black_box(&mut scratch[..])
  ));
  // Garbage.
  assert!(handle_step(
    black_box(&mut conn),
    black_box([0xff, 0xfe, 0x00].as_slice()),
    black_box(&mut scratch[..])
  ));
}

// ── connection control stream: the peer's GOAWAY (client role) ─────────────────

/// One control-stream receive step on the peer's control stream (id 3):
/// `handle_stream` → drain frames → drain transmits → drain events.
///
/// NOTE — NOT wrapped in `#[no_panic]`, for the reason `handle_step` gives: the
/// call tree is the whole receive FSM. This smoke still *runs* the GOAWAY parse,
/// its identifier checks and the coalesced event in release, with its arguments
/// through `black_box` at the call sites below.
fn control_step(
  conn: &mut h3_proto::Connection<h3_proto::Client>,
  bytes: &[u8],
  scratch: &mut [u8],
) -> bool {
  use h3_proto::event::StreamId;
  if let Ok(mut frames) = conn.handle_stream(StreamId::new(3), bytes, scratch) {
    while let Ok(Some(_)) = frames.next() {}
  }
  while conn.poll_transmit().is_some() {}
  while conn.poll_event().is_some() {}
  true
}

#[test]
fn connection_goaway_step_runs_clean() {
  use h3_proto::Connection;
  let mut conn = Connection::<h3_proto::Client>::new(h3_proto::Limits::new());
  let mut scratch = [0u8; 256];

  // The peer's control stream: its type byte, then an empty SETTINGS frame.
  assert!(control_step(
    black_box(&mut conn),
    black_box([0x00, 0x04, 0x00].as_slice()),
    black_box(&mut scratch[..])
  ));
  // GOAWAY(8).
  assert!(control_step(
    black_box(&mut conn),
    black_box([0x07, 0x01, 0x08].as_slice()),
    black_box(&mut scratch[..])
  ));
  // GOAWAY(4) as a 2-byte varint, split across two reads.
  assert!(control_step(
    black_box(&mut conn),
    black_box([0x07, 0x02, 0x40].as_slice()),
    black_box(&mut scratch[..])
  ));
  assert!(control_step(
    black_box(&mut conn),
    black_box([0x04].as_slice()),
    black_box(&mut scratch[..])
  ));
  // GOAWAY(60), larger than the last: H3_ID_ERROR, and the connection fails.
  assert!(control_step(
    black_box(&mut conn),
    black_box([0x07, 0x01, 0x3c].as_slice()),
    black_box(&mut scratch[..])
  ));
  // Inert once failed.
  assert!(control_step(
    black_box(&mut conn),
    black_box([0x07, 0x01, 0x00].as_slice()),
    black_box(&mut scratch[..])
  ));
}

// ── connection control stream: our own GOAWAY (server role) ────────────────────

/// Registers request stream `request`, sends (or repeats) our GOAWAY, then drains
/// transmits and events. The same NOTE as `handle_step`: a smoke, not a link
/// proof, run in release with its arguments through `black_box` below.
fn goaway_send_step(conn: &mut h3_proto::Connection<h3_proto::Server>, request: u64) -> bool {
  use h3_proto::event::{StreamId, StreamRole};
  conn.provide_stream(StreamRole::Request, StreamId::new(request));
  let sent = conn.goaway().is_ok();
  while conn.poll_transmit().is_some() {}
  while conn.poll_event().is_some() {}
  sent
}

#[test]
fn connection_goaway_send_runs_clean() {
  use h3_proto::{
    Connection,
    event::{StreamId, StreamRole},
  };
  let mut conn = Connection::<h3_proto::Server>::new(h3_proto::Limits::new());
  assert!(black_box(conn.start()).is_ok());
  conn.provide_stream(
    black_box(StreamRole::ControlOut),
    black_box(StreamId::new(3)),
  );
  // GOAWAY above request 0; then request 8 arrives at or above it and is rejected
  // (RESET_STREAM then STOP_SENDING), and the repeated GOAWAY sends nothing new.
  assert!(goaway_send_step(black_box(&mut conn), black_box(0)));
  assert!(goaway_send_step(black_box(&mut conn), black_box(8)));
  // A request id past the QUIC range — the largest `u64` that is a client-initiated
  // bidirectional ID — leaves no ID to carry: no GOAWAY, no overflow.
  let mut far = Connection::<h3_proto::Server>::new(h3_proto::Limits::new());
  assert!(black_box(far.start()).is_ok());
  far.provide_stream(
    black_box(StreamRole::ControlOut),
    black_box(StreamId::new(3)),
  );
  assert!(goaway_send_step(
    black_box(&mut far),
    black_box(u64::MAX - 3)
  ));
}

// ── the lie-check: this file's own guard against going vacuous ────────────────
//
// PERMANENT: the vacuous-proof failure mode the module doc's `black_box`
// section describes is silent by construction — it was measured happening in
// this very file — and this is the check that it has not come back. The file
// carries a shim that MUST NOT link — see `shim_lie` below for how — and CI
// asserts that the build FAILS (the `no-panic` job in
// `.github/workflows/ci.yml`); a green build there is the report that the guard
// has stopped working.
//
// It is a separate FEATURE rather than a `#[should_panic]` test because the
// failure is a link error: it kills the whole test binary, so it cannot share
// one with the shims it is checking. In debug the guard is off (the macro's
// `cfg_attr`), so `cargo hack --each-feature` and miri build and run this
// exactly like any other test and it passes on its assertion.
#[cfg(feature = "test-no-panic-lie")]
no_panic_shim! {
  /// A shim with a REACHABLE panic, fed the same way the real ones are.
  ///
  /// `input[0]` on a slice whose length the optimizer cannot see is a bounds
  /// check with a panicking edge. Nothing about it is subtle on purpose: what is
  /// being checked is the harness, not this expression.
  #[allow(clippy::indexing_slicing)]
  fn shim_lie(input: &[u8]) -> u8 {
    input[0]
  }
}

/// Building this test with `--features test-no-panic-lie --release` MUST FAIL to
/// link. See the block comment above.
#[cfg(feature = "test-no-panic-lie")]
#[test]
fn the_link_proof_is_not_vacuous() {
  assert_eq!(shim_lie(black_box(b"x".as_slice())), b'x');
}
