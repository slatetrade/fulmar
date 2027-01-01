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
//! Coverage: `FrameHeader::{decode, encode}`, `mask`, the streaming UTF-8
//! validator's `feed`, and the base64 encoder are each link-checked (they are
//! `#[inline]`, so they inline into the shim where `no-panic` can see the whole
//! body across the crate boundary). The full `Connection::handle` + drain step
//! is exercised but NOT link-checked — see [`handle_step`] for why (its call
//! tree is too deep to inline into one shim) and how its panic-freedom is held
//! instead.
//!
//! Two public calls are ABSENT from the link proof, deliberately:
//! `UpgradeOffer::from_head` and `UpgradeOffer::accept`. Their call trees
//! cross into `h1-proto` (the head's accessors, the mode edge's gates, the
//! tunnel's encoder), and this harness runs without fat LTO (see below), so no
//! shim here could see them whole. [`from_head_step`] and [`accept_step`] run
//! both in release instead, in the [`handle_step`] pattern.
//! `ClientExchange::handle` and `ServerExchange::handle` are likewise release
//! smokes rather than link shims because their call trees cross into
//! `h1-proto` (and reserve heap buffers) without fat LTO.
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
//! carrying bare literals, `FrameHeader::encode`'s 63-bit-length refusal arm
//! was given a reachable `out[0]` — a real panic edge on a path any caller
//! reaches by asking to encode a length with the high bit set — and the
//! release link stayed CLEAN while the test reported `ok`. The two lengths
//! passed here are `5` and `70_000`, so LLVM proved that arm dead and
//! `shim_encode` proved nothing about it. With the `black_box` calls below, the
//! same injection reds the link naming `shim_encode`.
//!
//! [`core::hint::black_box`] is what stops that. It hands the optimizer a value
//! it must treat as opaque, so the shim is compiled for real over input it
//! cannot see through, and a reachable panic edge inside it survives to the
//! link. EVERY argument at EVERY call site below is wrapped, the smoke
//! included — a smoke that folded away would stop running the code it is there
//! to run. Two details are load-bearing rather than stylistic:
//!
//! * Slices are wrapped **as slices** (`black_box(bytes.as_slice())`,
//!   `black_box(&mut buf[..])`), never as arrays. `black_box(&[1, 2, 3])`
//!   hides the pointer and leaves the LENGTH a compile-time constant, which is
//!   the half of a bounds check that matters.
//! * A shim whose answer is unused can be deleted whole, taking its body and
//!   its symbol with it, so every call either feeds an assertion or is itself
//!   wrapped in `black_box`. `shim_mask` returns `()` and is held instead by
//!   the opaque `&mut` it writes through: stores through a pointer LLVM cannot
//!   see are not dead.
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
//! The leaves shimmed here are `#[inline]` or generic, so this test crate compiles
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
//! cargo test -p websocket-proto --release --features test-no-panic --test no_panic
//!
//! # …and the lie-check, which MUST fail to build:
//! ! cargo test -p websocket-proto --release --features test-no-panic-lie --test no_panic
//! ```
//!
//! Deflate paths are deliberately excluded: `miniz_oxide` is not panic-free and
//! is not part of the no-panic contract.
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

use websocket_proto::{
  __no_panic_internals::{Utf8Validator, base64_encode},
  connection::{
    Connection, ConnectionConfig,
    role::{Client, Server},
  },
  constants::MAX_FRAME_HEADER,
  frame::{FrameHeader, Opcode, mask},
  h1_proto,
  handshake::{
    ExtraHeaders,
    h1::{
      Accept, ClientExchange, ClientOptions, ServerExchange, ServerHandshakeError, UpgradeOffer,
    },
  },
  negotiation::Negotiated,
  time::Instant,
};

// ── frame header decode ──────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`FrameHeader::decode`] — the inbound frame-grammar parser.
  fn shim_decode(buf: &[u8]) -> bool {
    FrameHeader::decode(buf).is_ok()
  }
}

#[test]
fn frame_decode_is_panic_free() {
  // The point is that each call RETURNS rather than panics; the verdicts vary
  // (complete / need-more / grammar error) and are checked elsewhere. The
  // ANSWER is wrapped as well as the input, because a call whose result is
  // dropped can be deleted whole — and a deleted call proves nothing. Exercise
  // the short, extended-length, truncated, and empty arms.
  black_box(shim_decode(black_box(
    [0x81, 0x05, b'H', b'e', b'l', b'l', b'o'].as_slice(),
  )));
  black_box(shim_decode(black_box([0x82, 0xFE, 0x01, 0x00].as_slice())));
  // 64-bit length arm.
  black_box(shim_decode(black_box(
    [0x88, 0xFF, 0, 0, 0, 0, 0, 0, 0, 1].as_slice(),
  )));
  // Truncated → need more.
  black_box(shim_decode(black_box([0x88].as_slice())));
  // Empty → need more.
  black_box(shim_decode(black_box([].as_slice())));
}

// ── frame header encode ──────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`FrameHeader::encode`] — outbound header serialization.
  fn shim_encode(opcode: Opcode, len: u64, mask_key: Option<[u8; 4]>, out: &mut [u8]) -> bool {
    FrameHeader::new(opcode, len)
      .with_fin(true)
      .with_mask(mask_key)
      .encode(out)
      .is_ok()
  }
}

#[test]
fn frame_encode_is_panic_free() {
  let mut out = [0u8; 14];
  assert!(shim_encode(
    black_box(Opcode::Text),
    black_box(5),
    black_box(None),
    black_box(&mut out[..])
  ));
  assert!(shim_encode(
    black_box(Opcode::Binary),
    black_box(70_000),
    black_box(Some([1, 2, 3, 4])),
    black_box(&mut out[..])
  ));
  // A length with the high bit set: §5.2's `payload_len` refusal arm, which no
  // length written here as a literal can reach — `len` arrives opaque, so the
  // arm is compiled rather than pruned. Refused, never a panic.
  assert!(!shim_encode(
    black_box(Opcode::Binary),
    black_box(0x8000_0000_0000_0000),
    black_box(None),
    black_box(&mut out[..])
  ));
  // Too-small buffer must return an error, never panic — including a buffer
  // with no room at all.
  let mut tiny = [0u8; 1];
  assert!(!shim_encode(
    black_box(Opcode::Text),
    black_box(5),
    black_box(None),
    black_box(&mut tiny[..])
  ));
  assert!(!shim_encode(
    black_box(Opcode::Text),
    black_box(5),
    black_box(None),
    black_box(&mut [][..])
  ));
}

// ── masking ──────────────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`mask`] — the in-place XOR transform.
  fn shim_mask(payload: &mut [u8], key: [u8; 4], offset: u64) {
    mask(payload, key, offset);
  }
}

#[test]
fn mask_is_panic_free() {
  // This shim answers `()`, so what keeps it from being deleted as dead is the
  // OPAQUE `&mut` it writes through: LLVM cannot prove a store through a
  // pointer it cannot see is unobserved.
  let mut payload = *b"the quick brown fox";
  shim_mask(
    black_box(&mut payload[..]),
    black_box([0xAA, 0xBB, 0xCC, 0xDD]),
    black_box(0),
  );
  // Non-zero offset arm — a continuation frame resumes mid-key.
  shim_mask(
    black_box(&mut payload[..]),
    black_box([0xAA, 0xBB, 0xCC, 0xDD]),
    black_box(3),
  );
  // An offset far past any payload length, which is the caller's counter
  // rather than this function's, so the wrap-around is its business.
  shim_mask(
    black_box(&mut payload[..]),
    black_box([0xAA, 0xBB, 0xCC, 0xDD]),
    black_box(u64::MAX),
  );
  // 23 bytes exercises all three tiers together (16-byte chunk + 4-byte chunk +
  // 3-byte tail), 16 bytes exercises the exact-multiple early return, and 7 bytes
  // exercises the 4-byte + tail arms with no 16-byte chunk.
  let mut twenty_three = [0x5Au8; 23];
  shim_mask(
    black_box(&mut twenty_three[..]),
    black_box([0x11, 0x22, 0x33, 0x44]),
    black_box(1),
  );
  let mut sixteen = [0x3Cu8; 16];
  shim_mask(
    black_box(&mut sixteen[..]),
    black_box([0x11, 0x22, 0x33, 0x44]),
    black_box(0),
  );
  let mut seven = [0xA5u8; 7];
  shim_mask(
    black_box(&mut seven[..]),
    black_box([0x11, 0x22, 0x33, 0x44]),
    black_box(2),
  );
  // Empty-slice arm.
  let mut empty: [u8; 0] = [];
  shim_mask(black_box(&mut empty[..]), black_box([0; 4]), black_box(0));
}

// ── UTF-8 validation ─────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over [`Utf8Validator::feed`] — the incremental text validator.
  fn shim_utf8(input: &[u8]) -> bool {
    let mut v = Utf8Validator::new();
    v.feed(input)
  }
}

#[test]
fn utf8_feed_is_panic_free() {
  // Multibyte.
  assert!(shim_utf8(black_box("héllo wörld".as_bytes())));
  // Empty.
  assert!(shim_utf8(black_box([].as_slice())));
  // Invalid → Err, never panics.
  assert!(!shim_utf8(black_box([0xFF, 0xFE].as_slice())));
  // Truncated 3-byte char → Ok(prefix len).
  assert!(shim_utf8(black_box([0xE2, 0x82].as_slice())));
}

// ── base64 encode ────────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over the internal base64 encoder (used by the handshake accept value).
  fn shim_base64(input: &[u8], out: &mut [u8]) -> bool {
    base64_encode(input, out).is_some()
  }
}

#[test]
fn base64_encode_is_panic_free() {
  let mut out = [0u8; 64];
  assert!(shim_base64(
    black_box([].as_slice()),
    black_box(&mut out[..])
  ));
  assert!(shim_base64(
    black_box(b"any carnal pleasure".as_slice()),
    black_box(&mut out[..])
  ));
  // Each remainder class of `as_chunks::<3>()` in turn — 0, 1 and 2 trailing
  // bytes, which are three different write patterns rather than one.
  assert!(shim_base64(
    black_box(b"abc".as_slice()),
    black_box(&mut out[..])
  ));
  assert!(shim_base64(
    black_box(b"abcd".as_slice()),
    black_box(&mut out[..])
  ));
  assert!(shim_base64(
    black_box(b"abcde".as_slice()),
    black_box(&mut out[..])
  ));
  // None, never panics: a buffer too small for the encoding, and one with no
  // room at all.
  let mut tiny = [0u8; 1];
  assert!(!shim_base64(
    black_box(b"too big for buffer".as_slice()),
    black_box(&mut tiny[..])
  ));
  assert!(!shim_base64(
    black_box(b"x".as_slice()),
    black_box(&mut [][..])
  ));
}

// ── the no-copy whole-message sends ──────────────────────────────────────────
//
// `prepare_binary` / `prepare_text` are the zero-copy path a `writev`-style
// driver takes, so they are hot in the sense this file cares about: they run
// per message, and they WRITE THROUGH the caller's buffer. Unlike
// `Connection::handle` below they are shallow enough to link-check — the whole
// tree is `plan_data_send`, the UTF-8 validator, `FrameHeader::encode` and
// `mask`, all monomorphized into this crate at the `Connection<Clock,
// Client<ShimRng>>` instantiation, which is what lets `no-panic` see the body
// without fat LTO (see the module doc's LTO section).
//
// THE TWO SHIMS MUST NOT SHARE A BODY. `shim-check` asks the linker for one
// DEFINED `no_panic::<shim>` symbol per declared shim, and identical code
// folding satisfies two names with one body — which leaves one proof empty
// while both look present. A sibling branch hit exactly that. These two answer
// different types (`usize` and `bool`) over different opcodes and, for text,
// a §8.1 validation the binary path does not run, so no folding can apply; the
// symbol addresses are checked to differ rather than assumed.

/// A deterministic mask-key source. The CLIENT role is deliberate: it is the
/// role whose `prepare_*` writes to the payload (`mask` in place), so the
/// server instantiation's paths are a strict subset of what this proves.
struct ShimRng(u8);

impl rand_core::TryRng for ShimRng {
  type Error = core::convert::Infallible;

  fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
    let mut b = [0u8; 4];
    self.try_fill_bytes(&mut b)?;
    Ok(u32::from_le_bytes(b))
  }

  fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
    let mut b = [0u8; 8];
    self.try_fill_bytes(&mut b)?;
    Ok(u64::from_le_bytes(b))
  }

  fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
    for d in dest {
      *d = self.0;
      self.0 = self.0.wrapping_add(1);
    }
    Ok(())
  }
}

fn client_conn() -> Connection<Clock, Client<ShimRng>> {
  Connection::new(
    &Negotiated::none(),
    ConnectionConfig::new(),
    Client::new(ShimRng(3)),
    Clock(0),
  )
}

no_panic_shim! {
  /// Shim over [`Connection::prepare_binary`] — the whole-message no-copy send,
  /// answering the header's LENGTH so the body cannot fold into the text shim.
  fn shim_prepare_binary(conn: &mut Connection<Clock, Client<ShimRng>>, payload: &mut [u8]) -> usize {
    match conn.prepare_binary(payload) {
      Ok(header) => header.as_slice().len(),
      Err(_) => 0,
    }
  }
}

#[test]
fn prepare_binary_is_panic_free() {
  let mut conn = client_conn();
  // Short-length arm: a 19-byte payload is 2 header bytes plus the 4-byte mask
  // key. The payload is masked IN PLACE, so the opaque `&mut` is also what
  // keeps the call from being deleted.
  let mut short = *b"the quick brown fox";
  assert_eq!(
    shim_prepare_binary(black_box(&mut conn), black_box(&mut short[..])),
    6
  );
  // Empty payload — the zero-length masking arm.
  let mut empty: [u8; 0] = [];
  assert_eq!(
    shim_prepare_binary(black_box(&mut conn), black_box(&mut empty[..])),
    6
  );
  // §5.2's 16-bit extended-length arm: 2 + 2 + 4.
  let mut long = [0xA5u8; 300];
  assert_eq!(
    shim_prepare_binary(black_box(&mut conn), black_box(&mut long[..])),
    8
  );
  // The refusal arm, reached through an opaque connection rather than a
  // literal: after a close, every data send answers `Closing`.
  conn
    .close(websocket_proto::frame::CloseCode::Normal, "")
    .expect("close an open connection");
  assert_eq!(
    shim_prepare_binary(black_box(&mut conn), black_box(&mut short[..])),
    0
  );
}

no_panic_shim! {
  /// Shim over [`Connection::prepare_text`] — the same send with RFC 6455
  /// §8.1's UTF-8 gate in front of it, answering a verdict rather than a length.
  fn shim_prepare_text(conn: &mut Connection<Clock, Client<ShimRng>>, payload: &mut [u8]) -> bool {
    conn.prepare_text(payload).is_ok()
  }
}

#[test]
fn prepare_text_is_panic_free() {
  let mut conn = client_conn();
  // Multibyte, so the validator walks continuation bytes rather than ASCII.
  let mut multibyte = "héllo wörld".as_bytes().to_vec();
  assert!(shim_prepare_text(
    black_box(&mut conn),
    black_box(&mut multibyte[..])
  ));
  let mut empty: [u8; 0] = [];
  assert!(shim_prepare_text(
    black_box(&mut conn),
    black_box(&mut empty[..])
  ));
  // Invalid UTF-8 → refused, never a panic, and the buffer is left alone.
  let mut invalid = [0xFFu8, 0xFE];
  assert!(!shim_prepare_text(
    black_box(&mut conn),
    black_box(&mut invalid[..])
  ));
  assert_eq!(invalid, [0xFF, 0xFE]);
  // A payload ending mid-codepoint: valid as a prefix, refused as a whole
  // message (§5.6 lets a FRAGMENT split a character; a `fin` frame may not).
  let mut truncated = [0xE2u8, 0x82];
  assert!(!shim_prepare_text(
    black_box(&mut conn),
    black_box(&mut truncated[..])
  ));
  // The extended-length arm on the text path too.
  let mut long = [b'x'; 300];
  assert!(shim_prepare_text(
    black_box(&mut conn),
    black_box(&mut long[..])
  ));
}

// ── the single-buffer in-place sends ─────────────────────────────────────────
//
// `encode_{binary,text,ping}_in_place` are the single-buffer zero-copy path
// (contiguous `buf[start..payload.end]` for `io_uring` fixed buffers). Each shim
// uses a distinct return type (`usize`, `bool`, `Option<usize>`) and distinct
// validation/opcode path so identical code folding cannot merge them.

no_panic_shim! {
  /// Shim over [`Connection::encode_binary_in_place`] — single-buffer zero-copy
  /// binary send, answering the framed range length.
  fn shim_encode_binary_in_place(
    conn: &mut Connection<Clock, Client<ShimRng>>,
    buf: &mut [u8],
    payload: core::ops::Range<usize>,
  ) -> usize {
    match conn.encode_binary_in_place(buf, payload) {
      Ok(range) => range.len(),
      Err(_) => 0,
    }
  }
}

#[test]
fn encode_binary_in_place_is_panic_free() {
  let mut conn = client_conn();

  let mut short = [0u8; MAX_FRAME_HEADER + 19];
  short[MAX_FRAME_HEADER..].copy_from_slice(b"the quick brown fox");
  assert_eq!(
    shim_encode_binary_in_place(
      black_box(&mut conn),
      black_box(&mut short[..]),
      black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 19),
    ),
    6 + 19
  );

  let mut empty = [0u8; MAX_FRAME_HEADER];
  assert_eq!(
    shim_encode_binary_in_place(
      black_box(&mut conn),
      black_box(&mut empty[..]),
      black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER),
    ),
    6
  );

  let mut long = [0xA5u8; MAX_FRAME_HEADER + 300];
  assert_eq!(
    shim_encode_binary_in_place(
      black_box(&mut conn),
      black_box(&mut long[..]),
      black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 300),
    ),
    8 + 300
  );

  // A range that ends before the buffer does: only the range is framed.
  assert_eq!(
    shim_encode_binary_in_place(
      black_box(&mut conn),
      black_box(&mut long[..]),
      black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 3),
    ),
    6 + 3
  );

  // Insufficient headroom, a range past the buffer, and an inverted range.
  assert_eq!(
    shim_encode_binary_in_place(
      black_box(&mut conn),
      black_box(&mut short[..]),
      black_box(5..MAX_FRAME_HEADER + 19),
    ),
    0
  );
  assert_eq!(
    shim_encode_binary_in_place(
      black_box(&mut conn),
      black_box(&mut empty[..]),
      black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 1),
    ),
    0
  );
  assert_eq!(
    shim_encode_binary_in_place(
      black_box(&mut conn),
      black_box(&mut short[..]),
      black_box(core::ops::Range {
        start: MAX_FRAME_HEADER + 1,
        end: MAX_FRAME_HEADER,
      }),
    ),
    0
  );

  // Refusal after close.
  conn
    .close(websocket_proto::frame::CloseCode::Normal, "")
    .expect("close an open connection");
  assert_eq!(
    shim_encode_binary_in_place(
      black_box(&mut conn),
      black_box(&mut short[..]),
      black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 19),
    ),
    0
  );
}

no_panic_shim! {
  /// Shim over [`Connection::encode_text_in_place`] — single-buffer zero-copy
  /// text send with RFC 6455 §8.1 UTF-8 validation, answering a verdict.
  fn shim_encode_text_in_place(
    conn: &mut Connection<Clock, Client<ShimRng>>,
    buf: &mut [u8],
    payload: core::ops::Range<usize>,
  ) -> bool {
    conn.encode_text_in_place(buf, payload).is_ok()
  }
}

#[test]
fn encode_text_in_place_is_panic_free() {
  let mut conn = client_conn();

  let text = "héllo wörld".as_bytes();
  let mut multibyte = vec![0u8; MAX_FRAME_HEADER + text.len()];
  multibyte[MAX_FRAME_HEADER..].copy_from_slice(text);
  assert!(shim_encode_text_in_place(
    black_box(&mut conn),
    black_box(&mut multibyte[..]),
    black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + text.len()),
  ));

  let mut empty = [0u8; MAX_FRAME_HEADER];
  assert!(shim_encode_text_in_place(
    black_box(&mut conn),
    black_box(&mut empty[..]),
    black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER),
  ));

  // Invalid UTF-8 and truncated multibyte arms leave the buffer untouched.
  let mut invalid = [0xAAu8; MAX_FRAME_HEADER + 2];
  invalid[MAX_FRAME_HEADER..].copy_from_slice(&[0xFF, 0xFE]);
  let snap = invalid;
  assert!(!shim_encode_text_in_place(
    black_box(&mut conn),
    black_box(&mut invalid[..]),
    black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 2),
  ));
  assert_eq!(invalid, snap);

  let mut truncated = [0xBBu8; MAX_FRAME_HEADER + 2];
  truncated[MAX_FRAME_HEADER..].copy_from_slice(&[0xE2, 0x82]);
  assert!(!shim_encode_text_in_place(
    black_box(&mut conn),
    black_box(&mut truncated[..]),
    black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 2),
  ));

  // Bytes behind the range are not validated: an empty range over the same
  // invalid bytes is a valid empty message.
  assert!(shim_encode_text_in_place(
    black_box(&mut conn),
    black_box(&mut invalid[..]),
    black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER),
  ));

  // Extended-length, short-headroom and inverted-range arms.
  let mut long = [b'x'; MAX_FRAME_HEADER + 300];
  assert!(shim_encode_text_in_place(
    black_box(&mut conn),
    black_box(&mut long[..]),
    black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 300),
  ));
  assert!(!shim_encode_text_in_place(
    black_box(&mut conn),
    black_box(&mut long[..]),
    black_box(2..MAX_FRAME_HEADER + 300),
  ));
  assert!(!shim_encode_text_in_place(
    black_box(&mut conn),
    black_box(&mut long[..]),
    black_box(core::ops::Range { start: 20, end: 19 }),
  ));
}

no_panic_shim! {
  /// Shim over [`Connection::encode_ping_in_place`] — single-buffer zero-copy
  /// control send, answering the frame start offset.
  fn shim_encode_ping_in_place(
    conn: &mut Connection<Clock, Client<ShimRng>>,
    buf: &mut [u8],
    payload: core::ops::Range<usize>,
  ) -> Option<usize> {
    conn
      .encode_ping_in_place(buf, payload)
      .ok()
      .map(|range| range.start)
  }
}

#[test]
fn encode_ping_in_place_is_panic_free() {
  let mut conn = client_conn();

  let mut ping = [0u8; MAX_FRAME_HEADER + 4];
  ping[MAX_FRAME_HEADER..].copy_from_slice(b"ping");
  assert_eq!(
    shim_encode_ping_in_place(
      black_box(&mut conn),
      black_box(&mut ping[..]),
      black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 4),
    ),
    Some(MAX_FRAME_HEADER - 6)
  );

  let mut empty = [0u8; 6];
  assert_eq!(
    shim_encode_ping_in_place(
      black_box(&mut conn),
      black_box(&mut empty[..]),
      black_box(6..6),
    ),
    Some(0)
  );

  // A 126-byte buffer with a 4-byte range: only the range counts toward the
  // 125-byte cap.
  let mut too_big = [0u8; MAX_FRAME_HEADER + 126];
  assert_eq!(
    shim_encode_ping_in_place(
      black_box(&mut conn),
      black_box(&mut too_big[..]),
      black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 4),
    ),
    Some(MAX_FRAME_HEADER - 6)
  );

  // Oversized (> 125 B), short headroom, past-the-buffer and inverted arms.
  assert_eq!(
    shim_encode_ping_in_place(
      black_box(&mut conn),
      black_box(&mut too_big[..]),
      black_box(MAX_FRAME_HEADER..MAX_FRAME_HEADER + 126),
    ),
    None
  );
  assert_eq!(
    shim_encode_ping_in_place(
      black_box(&mut conn),
      black_box(&mut ping[..]),
      black_box(5..MAX_FRAME_HEADER + 4),
    ),
    None
  );
  assert_eq!(
    shim_encode_ping_in_place(
      black_box(&mut conn),
      black_box(&mut empty[..]),
      black_box(32..32),
    ),
    None
  );
  assert_eq!(
    shim_encode_ping_in_place(
      black_box(&mut conn),
      black_box(&mut ping[..]),
      black_box(core::ops::Range { start: 9, end: 8 }),
    ),
    None
  );
}

// ── the timer tick, and the monotonicity check inside it ─────────────────────
//
// `Connection::accept_now` is the new leaf: one `Ord` comparison and a store,
// reached from all four `now`-taking entry points (`handle` and `observe`
// share one refusal site; `poll_transmit` and `handle_timeout` have their own).
// `handle_timeout` is the shallowest of the four by a wide margin — its whole tree is that comparison,
// two `matches!` on the lifecycle, two `Option` compares and one
// `checked_add_duration` — so it is the one that can be link-checked, and
// checking it compiles the leaf. `handle` and `poll_transmit` reach the same
// leaf and are exercised by the smoke below, which is not link-checked for the
// reasons `handle_step` gives.
//
// Its body is a `match` over `Result<Option<Closed>, _>` answering a `u8`,
// which no other shim in this file spells — the folding hazard the `prepare_*`
// pair carries does not arise.
//
// Under `assert-contracts` the clock refusal inside `handle_timeout` becomes a
// reachable `panic!`, so this shim proves nothing there and is not built there:
// it and its test are gated off that feature, and `shim_assert_contracts`
// below, the same body gated on it, is that build's must-fail control. Both
// gates are ones `xtask shim-check` admits. The control is declared in its
// `PROOFS` table, and a real shim may carry the negation of a declared
// control's gate, which marks it as the shim that control stands in for.

#[cfg(not(feature = "assert-contracts"))]
no_panic_shim! {
  /// Shim over [`Connection::handle_timeout`] — the timer tick, and with it the
  /// monotonicity comparison every `now`-taking entry point runs.
  fn shim_handle_timeout(conn: &mut Connection<Clock, Server>, now: u64) -> u8 {
    match conn.handle_timeout(Clock(now)) {
      Ok(Some(_)) => 2,
      Ok(None) => 1,
      Err(_) => 0,
    }
  }
}

#[cfg(not(feature = "assert-contracts"))]
#[test]
fn handle_timeout_is_panic_free() {
  use core::time::Duration;
  let mut conn: Connection<Clock, Server> = Connection::new(
    &Negotiated::none(),
    ConnectionConfig::new().with_keepalive(Some(Duration::from_secs(5))),
    Server::new(),
    Clock(0),
  );
  // Nothing due yet.
  assert_eq!(
    shim_handle_timeout(black_box(&mut conn), black_box(1)),
    1,
    "not due"
  );
  // The keepalive fires and re-arms: `checked_add_duration` on a live counter.
  assert_eq!(
    shim_handle_timeout(black_box(&mut conn), black_box(5_000_000_000)),
    1,
    "keepalive queued"
  );
  // The re-arm arm where the addition OVERFLOWS — `checked_add_duration`
  // answers `None` rather than panicking, which is the contract `time.rs`
  // states and the one this crate's arithmetic lint wall relies on.
  assert_eq!(
    shim_handle_timeout(black_box(&mut conn), black_box(u64::MAX)),
    1,
    "overflowing re-arm"
  );
  // The refusal arm: an instant earlier than one already seen.
  //
  // With `assert-contracts` this arm PANICS by design — it is the one error
  // class routed through `contract::contract_violation` — so driving it would
  // abort `cargo test -p websocket-proto --all-features`, which is a CI step.
  // That is why the whole test is gated off the feature with its shim. The
  // feature-on behaviour has its own coverage: the control below for the
  // link, and `connection::tests::assert_contracts`, which asserts the panic at
  // all four `now`-taking entry points with `#[should_panic]` matching the
  // contract's own words.
  assert_eq!(
    shim_handle_timeout(black_box(&mut conn), black_box(0)),
    0,
    "clock went backwards"
  );
}

// ── the `assert-contracts` control: this build MUST FAIL to link ─────────────
//
// With `assert-contracts` the clock refusal is a reachable panic, so a release
// build of this file under that feature has to FAIL to link, with `no-panic`'s
// error naming `shim_assert_contracts` — which is what the `no-panic` job's
// must-fail step greps for. A feature that turns an error into a panic and has
// never been seen to produce one is a feature nothing checks: misspelled,
// `cfg`'d out or routed past, it would leave every job green while the crate
// answered `Err` exactly as before.
//
// The test drives only instants that move forward, so in debug — where the
// guard is off, and `cargo test --all-features`, `cargo hack --each-feature`
// and miri run this like any other test — it passes on its assertion. The link
// sees the shim compiled over an opaque `now`, which reaches the refusal either
// way.
#[cfg(feature = "assert-contracts")]
no_panic_shim! {
  /// [`Connection::handle_timeout`] under `assert-contracts`, where the clock
  /// refusal inside it is a reachable panic: the one this build must report.
  fn shim_assert_contracts(conn: &mut Connection<Clock, Server>, now: u64) -> u8 {
    match conn.handle_timeout(Clock(now)) {
      Ok(Some(_)) => 2,
      Ok(None) => 1,
      Err(_) => 0,
    }
  }
}

/// Building this test with `--features assert-contracts,test-no-panic
/// --release` MUST FAIL to link. See the block comment above.
#[cfg(feature = "assert-contracts")]
#[test]
fn the_contract_panic_reaches_the_link() {
  use core::time::Duration;
  let mut conn: Connection<Clock, Server> = Connection::new(
    &Negotiated::none(),
    ConnectionConfig::new().with_keepalive(Some(Duration::from_secs(5))),
    Server::new(),
    Clock(0),
  );
  assert_eq!(
    shim_assert_contracts(black_box(&mut conn), black_box(1)),
    1,
    "not due"
  );
}

// ── connection handle + drain (server role, no deflate) ──────────────────────

/// Newtype clock so the connection under test is a concrete, fully
/// monomorphized type.
#[derive(Copy, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Clock(u64);

impl Instant for Clock {
  fn checked_add_duration(self, dur: core::time::Duration) -> Option<Self> {
    u64::try_from(dur.as_nanos())
      .ok()
      .and_then(|n| self.0.checked_add(n))
      .map(Clock)
  }

  fn checked_duration_since(self, earlier: Self) -> Option<core::time::Duration> {
    self
      .0
      .checked_sub(earlier.0)
      .map(core::time::Duration::from_nanos)
  }
}

/// One full receive step: `handle` → drain every event → drain `poll_transmit`.
///
/// NOTE — this path is NOT wrapped in `#[no_panic]`. `no-panic` proves
/// panic-freedom only for code the optimizer fully inlines into the shim, and
/// across the test↔library crate boundary that means the *entire* call tree.
/// The five leaf shims above (`decode`/`encode`/`mask`/`utf8`/`base64`) inline
/// cleanly and ARE link-checked; the connection step fans out across the whole
/// receive/transmit state machine (frame dispatch, control assembly, close
/// decoding, frame serialization) — dozens of functions — which cannot inline
/// into one shim without pervasively `#[inline]`-annotating the library purely
/// to satisfy a test, an unacceptable hit to production codegen. Its
/// panic-freedom is instead held by the crate-wide clippy lint wall
/// (`unwrap_used`/`indexing_slicing`/`arithmetic_side_effects`/… in `lib.rs`),
/// transitively covering exactly these functions. This smoke still *runs* the
/// path in release so a panic would surface as a test failure — which is why
/// its arguments go through `black_box` too: a smoke that folded away would
/// stop running the code it is here to run.
fn handle_step(conn: &mut Connection<Clock, Server>, bytes: &mut [u8], out: &mut [u8]) -> bool {
  // Scope the events cursor so its borrow of `conn` ends before draining.
  {
    let mut events = match conn.handle(Clock(0), bytes) {
      Ok(ev) => ev,
      Err(_) => return false,
    };
    while events.next().is_some() {}
  }
  loop {
    match conn.poll_transmit(Clock(0), out) {
      Ok(Some(_)) => {}
      Ok(None) => return true,
      Err(_) => return false,
    }
  }
}

#[test]
fn connection_handle_step_runs_clean() {
  let mut conn: Connection<Clock, Server> = Connection::new(
    &Negotiated::none(),
    ConnectionConfig::new(),
    Server::new(),
    Clock(0),
  );

  // A masked text frame "Hi" (client→server) plus a masked ping — both data
  // and control paths, including the pong-echo queue and its drain.
  let mut text = masked_frame(Opcode::Text, b"Hi");
  let mut out = [0u8; 32];
  assert!(handle_step(
    black_box(&mut conn),
    black_box(&mut text[..]),
    black_box(&mut out[..])
  ));

  let mut ping = masked_frame(Opcode::Ping, b"p");
  assert!(handle_step(
    black_box(&mut conn),
    black_box(&mut ping[..]),
    black_box(&mut out[..])
  ));
}

/// Builds one masked client→server frame into an owned `Vec` (test helper —
/// not panic-checked; the production `mask`/`encode` it calls are shimmed
/// above).
fn masked_frame(opcode: Opcode, payload: &[u8]) -> Vec<u8> {
  const KEY: [u8; 4] = [0x21, 0x09, 0x77, 0x3A];
  let header = FrameHeader::new(opcode, payload.len() as u64)
    .with_fin(true)
    .with_mask(Some(KEY));
  let mut buf = vec![0u8; header.header_len() + payload.len()];
  let n = header.encode(&mut buf).expect("encode test frame header");
  buf[n..].copy_from_slice(payload);
  mask(&mut buf[n..], KEY, 0);
  buf
}

// ── the h1 upgrade a General connection reads (server role) ──────────────────
//
// `UpgradeOffer::from_head` and `UpgradeOffer::accept` are the module doc's two
// recorded absences: their call trees reach into `h1-proto` through calls that
// are not `#[inline]` (the head's field walks, the mode edge's gates, the
// tunnel's encoder), and this harness has no fat LTO to see across them, so a
// shim would report a panic that is not there. Both crates' clippy walls hold
// their panic-freedom, as `handle_step`'s is held. The smokes still RUN both in
// release, every argument opaque, so a panic would fail the test.

/// A conforming RFC 6455 §4.2.1 upgrade request.
const UPGRADE_REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: server.example.com\r\n\
Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 13\r\n\r\n";

/// The same, stating `Expect: 100-continue`, so the 100 is written ahead of the 101.
const EXPECT_REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: server.example.com\r\n\
Upgrade: websocket\r\nConnection: Upgrade\r\nExpect: 100-continue\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

/// The same, stating `close`, so the transition refuses it after the pure
/// check passed it.
const CLOSING_REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: server.example.com\r\n\
Upgrade: websocket\r\nConnection: Upgrade, close\r\n\
Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";

/// The same, asking for version 8, which the pure check refuses.
const VERSION_8_REQUEST: &[u8] = b"GET /chat HTTP/1.1\r\nHost: server.example.com\r\n\
Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
Sec-WebSocket-Version: 8\r\n\r\n";

/// One pure upgrade check: a General pump reads `request`, and
/// `UpgradeOffer::from_head` checks each head it hands out. Answers whether a
/// head passed.
///
/// NOT link-checked: see the section comment above.
fn from_head_step(request: &[u8]) -> bool {
  let mut general = h1_proto::Connection::<h1_proto::Server, h1_proto::General>::new();
  let mut items = general.handle(request);
  let mut passed = false;
  while let Ok(Some(item)) = items.next() {
    if let h1_proto::Item::Head { view, .. } = item {
      passed |= UpgradeOffer::from_head(&view).is_ok();
    }
  }
  passed
}

#[test]
fn upgrade_offer_from_head_runs_clean() {
  assert!(from_head_step(black_box(UPGRADE_REQUEST)));
  // The refusal arm: RFC 6455 §4.2.1 item 6 wants version 13.
  assert!(!from_head_step(black_box(VERSION_8_REQUEST)));
}

/// One whole upgrade: a General pump reads `request`, `from_head` checks the
/// head, and `accept` switches the connection and writes the answer into
/// `out`. Answers the bytes written, or 0 for a refusal.
///
/// NOT link-checked: see the section comment above.
fn accept_step(request: &[u8], out: &mut [u8]) -> usize {
  let mut general = h1_proto::Connection::<h1_proto::Server, h1_proto::General>::new();
  let mut head = None;
  let consumed = {
    let mut items = general.handle(request);
    while let Ok(Some(item)) = items.next() {
      if let h1_proto::Item::Head { view, .. } = item {
        head = Some(view);
      }
    }
    items.consumed()
  };
  let Some(Ok(offer)) = head.map(|view| UpgradeOffer::from_head(&view)) else {
    return 0;
  };
  let leftover = request.get(consumed..).unwrap_or_default();
  match offer.accept(general, &Accept::new(), &ExtraHeaders::new(), leftover, out) {
    Ok(upgraded) => upgraded.written(),
    Err(_) => 0,
  }
}

/// One stale offer: a General pump reads `request` as A, A is answered, the
/// pump reads `request` again as B, and `accept` is offered A's head. Answers
/// whether `accept` refused it at its head check, before any gate.
///
/// NOT link-checked: see the section comment above.
fn stale_accept_step(request: &[u8], out: &mut [u8]) -> bool {
  const LENGTH_0: &[(&str, &[u8])] = &[("Content-Length", b"0")];
  let mut general = h1_proto::Connection::<h1_proto::Server, h1_proto::General>::new();
  let mut stale = None;
  {
    let mut items = general.handle(request);
    while let Ok(Some(item)) = items.next() {
      if let h1_proto::Item::Head { view, .. } = item {
        stale = Some(view);
      }
    }
  }
  let mut answer = [0u8; 64];
  let answered = general.send_response(
    400,
    b"Bad Request",
    LENGTH_0,
    h1_proto::BodyPlan::None,
    &mut answer,
  );
  let consumed = {
    let mut items = general.handle(request);
    while let Ok(Some(_)) = items.next() {}
    items.consumed()
  };
  let Some(Ok(offer)) = stale.map(|view| UpgradeOffer::from_head(&view)) else {
    return false;
  };
  let leftover = request.get(consumed..).unwrap_or_default();
  answered.is_ok()
    && offer
      .accept(general, &Accept::new(), &ExtraHeaders::new(), leftover, out)
      .is_err_and(|refused| {
        *refused.reason() == h1_proto::TunnelWithRefused::Step(ServerHandshakeError::HeadMismatch)
      })
}

#[test]
fn upgrade_offer_accept_runs_clean() {
  let mut out = [0u8; 512];
  // The switch: the 101 alone, then the 100 and the 101.
  assert!(accept_step(black_box(UPGRADE_REQUEST), black_box(&mut out[..])) > 0);
  assert!(accept_step(black_box(EXPECT_REQUEST), black_box(&mut out[..])) > 0);
  // A refusal inside the step: `out` cannot hold the 101.
  let mut tiny = [0u8; 8];
  assert_eq!(
    accept_step(black_box(UPGRADE_REQUEST), black_box(&mut tiny[..])),
    0
  );
  // A refusal at the transition's gates: the request stated `close`.
  assert_eq!(
    accept_step(black_box(CLOSING_REQUEST), black_box(&mut out[..])),
    0
  );
  // A refusal ahead of the gates: the offer's head is a request the connection
  // has already answered, not the one it holds.
  assert!(stale_accept_step(
    black_box(UPGRADE_REQUEST),
    black_box(&mut out[..])
  ));
}

// ── buffered h1 exchanges (ClientExchange::handle, ServerExchange::handle) ───
//
// Like `UpgradeOffer::{from_head, accept}` and `Connection::handle` above,
// both `ClientExchange::handle` and `ServerExchange::handle` cross into
// `h1-proto` (and reserve heap buffers), and this harness runs without fat LTO,
// so they run as release-mode opaque smokes rather than `no_panic_shim!`
// entries; their panic-freedom is held by the crate-wide clippy lint wall.

fn client_exchange_handle_step(ex: &mut ClientExchange, input: &[u8]) -> u8 {
  match ex.handle(input) {
    Ok(websocket_proto::handshake::h1::ClientStep::NeedMore) => 1,
    Ok(websocket_proto::handshake::h1::ClientStep::Complete { .. }) => 2,
    Ok(websocket_proto::handshake::h1::ClientStep::Refused { .. }) => 3,
    Err(_) => 0,
  }
}

fn server_exchange_handle_step(ex: &mut ServerExchange, input: &[u8]) -> u8 {
  match ex.handle(input) {
    Ok(websocket_proto::handshake::h1::ServerProgress::NeedMore) => 1,
    Ok(websocket_proto::handshake::h1::ServerProgress::Upgrade(_)) => 2,
    Ok(websocket_proto::handshake::h1::ServerProgress::Closed) => 3,
    Ok(_) | Err(_) => 0,
  }
}

#[test]
fn client_exchange_handle_runs_clean() {
  let mut ex = ClientExchange::new(
    ClientOptions::new("server.example.com", "/chat"),
    &mut ShimRng(7),
  )
  .expect("valid client exchange");
  assert_eq!(
    client_exchange_handle_step(black_box(&mut ex), black_box(b"HTTP/1.1 100 ".as_slice())),
    1
  );
  assert_eq!(
    client_exchange_handle_step(
      black_box(&mut ex),
      black_box(b"Continue\r\n\r\nHTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n".as_slice()),
    ),
    3
  );
  let mut ok = ClientExchange::new(
    ClientOptions::new("server.example.com", "/chat"),
    &mut ShimRng(11),
  )
  .expect("valid client exchange");
  let mut srv = ServerExchange::new();
  match srv
    .handle(ok.output())
    .expect("server classifies client request")
  {
    websocket_proto::handshake::h1::ServerProgress::Upgrade(mut pending) => {
      pending
        .validate_accept(&Accept::new())
        .expect("valid accept");
    }
    other => panic!("expected upgrade, got {other:?}"),
  }
  srv.accept(&ExtraHeaders::new()).expect("encode 101");
  let resp = srv.output().to_vec();
  assert_eq!(
    client_exchange_handle_step(black_box(&mut ok), black_box(resp.as_slice())),
    2
  );
  let mut bad = ClientExchange::new(
    ClientOptions::new("server.example.com", "/chat"),
    &mut ShimRng(9),
  )
  .expect("valid client exchange");
  assert_eq!(
    client_exchange_handle_step(
      black_box(&mut bad),
      black_box(b"GARBAGE\r\n\r\n".as_slice())
    ),
    0
  );
}

#[test]
fn server_exchange_handle_runs_clean() {
  let mut ex = ServerExchange::new();
  assert_eq!(
    server_exchange_handle_step(black_box(&mut ex), black_box(&UPGRADE_REQUEST[..16])),
    1
  );
  assert_eq!(
    server_exchange_handle_step(black_box(&mut ex), black_box(&UPGRADE_REQUEST[16..])),
    2
  );
  let mut bad = ServerExchange::new();
  assert_eq!(
    server_exchange_handle_step(black_box(&mut bad), black_box(VERSION_8_REQUEST)),
    0
  );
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
