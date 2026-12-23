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
//! Coverage: `find_head_end`, `validate_field_value`,
//! `parse_request_head_into` and `parse_response_head_into`, and in a build with
//! `index` the same two with the index-first reader in front of them,
//! `parse_request_line`, `parse_status_line`,
//! `Target::scheme`, `Target::authority`, `Target::path_and_query`, `target_uri`,
//! `parse_chunk_size` (internal leaf and stateless line parser),
//! `parse_chunk_data_end`, `parse_chunk`, `parse_chunk_trailers_into`,
//! `head_digest` and the inbound body budget's four leaves —
//! `overruns`, `charge`, `widen` and `headroom` — are each link-checked via
//! `#[no_panic]` shims: the head-terminator scan, the §3 request-line codec,
//! the §4 status-line codec, the request-target parts and §3.3 target URI, the
//! `1*HEXDIG` reader whose checked accumulation is the framing path's one
//! arithmetic overflow risk, the FNV-1a head fold, whose XOR and wrapping
//! multiply run once per byte of a block up to `MAX_HEAD_BYTES` long, and the
//! four pure functions that carry the whole of the body bound's arithmetic —
//! `charge` in particular runs once per payload item the crate hands over. So is
//! `OwnedHead::view`, together with the field walk a `header` lookup runs over
//! the view it rebuilds. And so is `Connection<Server, General>::into_tunnel_with`,
//! with a trivial step: the server mode edge's gates, run from a borrow, the
//! commit, and the hand-back on either refusal. So is
//! `Connection<Server, General>::head_is_current`: the comparison of a head's
//! exchange with the current one and, behind a recorded upgrade offer, the
//! digest of its block. The connections both are handed have read their
//! requests outside the shims, because reading one is the receive FSM, which
//! is a smoke below.
//!
//! And so is `send_body_framing`, through two shims, one for each role that
//! compiles it. `shim_send_body_framing_server` covers the body gate, the three
//! plans' arms, the chunk-size line a chunked body opens a chunk with, and the
//! commit. `shim_send_body_framing_client` covers the same call on the role
//! whose body gate has a branch for a request body whose response was refused.
//! Both answer the call's own result, so no arm can be dropped as dead.
//!
//! Two public calls are ABSENT, deliberately: `OwnedHead::from` and
//! `OwnedHead::clone`. Each allocates a copy of the block, and a failed
//! allocation runs the global allocation-error handler: it aborts on `std`, and
//! the default `no_std` handler panics. So neither has a panic-free claim for a
//! shim to prove; the type's own doc states the caveat, and the test below
//! builds its `OwnedHead` outside the shim.
//!
//! Three shims are NOT here any more: the RFC 9110 §5.6.6 parameterised-list
//! walk, the §12.4.2 `qvalue` reader and the §12.5.1 weight selection went to
//! `http-semantics/tests/no_panic.rs` with the `grammar` and `media` code they
//! prove, under that crate's own must-fail lie control. Nothing was weakened by
//! the move, and the reason is worth being exact about, because it is NOT that
//! a cross-crate shim proves nothing: from this file, with fat LTO, a panic
//! injected into `http_semantics::media::parse_qvalue` reddened the link naming
//! two shims and one injected into `http_semantics::grammar::is_token`
//! reddened it naming two more. What changed is which crate owns the proof, not
//! whether one exists. The `fn`-pointer hazard those three carried travelled
//! with them, and is documented where they now live, with what closed it.
//!
//! Three paths are exercised as **smoke tests only** (NOT link-checked), each
//! for a reason recorded at its own section: `encode_request_head` formats
//! through `&mut dyn FnMut` and `&mut dyn Sink` indirections, and `scan_head`
//! and the `Connection::handle` step both fan out too far to inline into one
//! shim.
//! Their panic-freedom is held by the crate-wide clippy lint wall
//! (`unwrap_used` / `indexing_slicing` / `arithmetic_side_effects` / …) plus
//! the split, smuggling and differential suites; the smokes still *run* them in
//! release, so any panic would surface as a test failure.
//!
//! # Every argument goes through `black_box`
//!
//! Not a style choice — without it this file proves NOTHING. A shim called only
//! with compile-time constants is constant-folded by LLVM before `no-panic`'s
//! guard is evaluated: the call disappears, the shim's body is never
//! instantiated over unknown input, and the symbol whose presence would fail
//! the link is never emitted. Every shim then "passes" whatever its body does.
//!
//! [`core::hint::black_box`] is what stops that. It hands the optimizer a value
//! it must treat as opaque, so the shim is compiled for real over input it
//! cannot see through, and a reachable panic edge inside it survives to the
//! link. EVERY argument at EVERY call site below is wrapped, smokes included —
//! a smoke that folded away would stop running the code it is there to run.
//!
//! [`the_link_proof_is_not_vacuous`] is the permanent check that this still
//! holds: under the internal `test-no-panic-lie` feature the file grows one
//! shim with a deliberately reachable panic, fed through `black_box` exactly as
//! the real ones are, and BUILDING IT MUST FAIL. CI asserts that failure (see
//! the `no-panic` job), so a future change that disarms the guard — a dropped
//! `black_box`, a profile without LTO, a `no-panic` release that stops
//! emitting the symbol — turns that step green and reds the build.
//!
//! # Running it
//!
//! Run it the way CI does. Two settings are part of the invocation rather than
//! optimizations:
//!
//! * **release** — `no-panic` only proves anything once the optimizer has
//!   pruned provably-dead panic branches. In debug the link guard is disabled
//!   (see the macro below) and would otherwise false-positive.
//! * **fat LTO** — the shims live in this crate and the code under test lives
//!   in `h1-proto`, whose leaves are not `#[inline]`. Without whole-program
//!   optimization the linker sees an opaque cross-crate call that might unwind,
//!   and EVERY shim false-positives regardless of its body. LTO is what gives
//!   `no-panic` the whole body to reason about; it is set on the command line
//!   so the crate's own release profile stays untouched.
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p h1-proto --release --features test-no-panic --test no_panic
//!
//! # …and the lie-check, which MUST fail to build:
//! ! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p h1-proto --release --features test-no-panic-lie --test no_panic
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

use h1_proto::{
  __no_panic_internals::{
    charge, encode_request_head, encode_status_head_slice, find_head_end, head_digest, headroom,
    overruns, parse_chunk_size, parse_request_head_indexed, parse_request_line,
    parse_response_head_indexed, parse_status_line, scan_head, validate_field_value, widen,
  },
  BodyFraming, BodyPlan, Error, H1Error, HeaderSlots, MAX_HEAD_BYTES, OwnedHead, ParseOptions,
  ParsedChunk, PayloadFraming, ResponseContext, Target, parse_chunk, parse_chunk_data_end,
  parse_chunk_size as parse_stateless_chunk_size, parse_chunk_trailers_into,
  parse_request_head_into, parse_response_head_into, target_uri,
};

// ── head-terminator scan ──────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `head::find_head_end` — the incremental CRLFCRLF scan that
  /// decides where a head ends.
  fn shim_find_head_end(input: &[u8], from: usize) -> bool {
    find_head_end(input, from).is_ok()
  }
}

#[test]
fn find_head_end_is_panic_free() {
  const HEAD: &[u8] = b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n";
  // A whole head, scanned from the start.
  assert!(shim_find_head_end(black_box(HEAD), black_box(0)));
  // Resumed past the first line — the watermark path with its three-byte
  // overlap re-read.
  assert!(shim_find_head_end(black_box(HEAD), black_box(16)));
  // A watermark past the end of the input: `from` is the caller's, so the
  // clamping is the function's business.
  assert!(shim_find_head_end(black_box(HEAD), black_box(999)));
  // No terminator yet → Ok(None), never a panic.
  assert!(shim_find_head_end(
    black_box(b"GET / HTTP/1.1\r\n"),
    black_box(0)
  ));
  // A lone trailing CR is inconclusive rather than bare.
  assert!(shim_find_head_end(
    black_box(b"GET / HTTP/1.1\r"),
    black_box(0)
  ));
  assert!(shim_find_head_end(black_box(b""), black_box(0)));
  // A bare LF → Err, never a panic.
  assert!(!shim_find_head_end(
    black_box(b"GET / HTTP/1.1\n"),
    black_box(0)
  ));
}

// ── SWAR field-value validator ────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `head::swar::validate_field_value` — the pure-safe 64-bit SWAR
  /// field-value validator.
  fn shim_validate_field_value(bytes: &[u8]) -> Result<(), usize> {
    validate_field_value(bytes)
  }
}

#[test]
fn validate_field_value_is_panic_free() {
  assert_eq!(shim_validate_field_value(black_box(b"")), Ok(()));
  assert_eq!(
    shim_validate_field_value(black_box(b"text/html; charset=utf-8")),
    Ok(())
  );
  assert_eq!(
    shim_validate_field_value(black_box(b"tab\tinside\xC3\xA9\xFFobs")),
    Ok(())
  );
  assert_eq!(
    shim_validate_field_value(black_box(b"01234567\t\x08abcdef")),
    Err(9)
  );
  assert_eq!(
    shim_validate_field_value(black_box(b"0123456789abcdef\x7F")),
    Err(16)
  );
  assert_eq!(
    shim_validate_field_value(black_box(
      b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\t \x80\xff"
    )),
    Ok(())
  );
  assert_eq!(
    shim_validate_field_value(black_box(
      b"0123456789abcdef0123456789abcdef0123456789abcdef\x00tail"
    )),
    Err(48)
  );
}

// ── stateless HeaderSlots head parsers ────────────────────────────────────────

no_panic_shim! {
  /// Shim over `parse_request_head_into`, including full RFC 9112 / RFC 9110
  /// start-line, target, `Host`, `CONNECT`, and `BodyFraming` validation plus
  /// `HeaderSlots` lookup and iteration.
  fn shim_parse_request_head_into_strict(input: &[u8], options: ParseOptions) -> usize {
    let mut slots = HeaderSlots::<16>::new();
    match parse_request_head_into(input, &mut slots, options) {
      Ok(Some(head)) => {
        let framing_tag = match head.framing() {
          BodyFraming::None => 1usize,
          BodyFraming::ContentLength(len) => {
            2usize.wrapping_add(usize::try_from(len).unwrap_or(usize::MAX))
          }
          BodyFraming::Chunked => 3usize,
          BodyFraming::ReadToClose => 4usize,
        };
        let mut acc = head
          .consumed()
          .wrapping_add(head.header_count())
          .wrapping_add(head.request_line().method.len())
          .wrapping_add(framing_tag);
        if let Some(first) = head.get(0) {
          acc = acc
            .wrapping_add(first.name_bytes().len())
            .wrapping_add(first.value().len());
        }
        for field in head.headers() {
          acc = acc
            .wrapping_add(field.name().len())
            .wrapping_add(field.name_bytes().len())
            .wrapping_add(field.value().len());
        }
        if let Some(host) = head.header("host") {
          acc = acc.wrapping_add(host.len());
        }
        for value in head.header_all("x-a") {
          acc = acc.wrapping_add(value.len());
        }
        acc
      }
      Ok(None) => slots.len(),
      Err(_) => slots.capacity(),
    }
  }
}

no_panic_shim! {
  /// Shim over `parse_response_head_into`, including RFC 9112 §6.3
  /// `BodyFraming` and `Transfer-Encoding` coding-list classification, `101`
  /// upgrade checks, and `HeaderSlots` lookup and iteration.
  fn shim_parse_response_head_into_strict(input: &[u8], options: ParseOptions) -> usize {
    let mut slots = HeaderSlots::<16>::new();
    match parse_response_head_into(input, &mut slots, options) {
      Ok(Some(head)) => {
        let framing_tag = match head.framing() {
          BodyFraming::None => 1usize,
          BodyFraming::ContentLength(len) => {
            2usize.wrapping_add(usize::try_from(len).unwrap_or(usize::MAX))
          }
          BodyFraming::Chunked => 3usize,
          BodyFraming::ReadToClose => 4usize,
        };
        let mut acc = head
          .consumed()
          .wrapping_add(head.header_count())
          .wrapping_add(usize::from(head.status_line().code))
          .wrapping_add(framing_tag);
        if let Some(first) = head.get(0) {
          acc = acc
            .wrapping_add(first.name_bytes().len())
            .wrapping_add(first.value().len());
        }
        for field in head.headers() {
          acc = acc
            .wrapping_add(field.name().len())
            .wrapping_add(field.name_bytes().len())
            .wrapping_add(field.value().len());
        }
        if let Some(cl) = head.header("content-length") {
          acc = acc.wrapping_add(cl.len());
        }
        for value in head.header_all("transfer-encoding") {
          acc = acc.wrapping_add(value.len());
        }
        acc
      }
      Ok(None) => slots.len(),
      Err(_) => slots.capacity(),
    }
  }
}

no_panic_shim! {
  /// Shim over the request parser with the index-first reader in front of it, in
  /// a build with `index`: both passes over a head, the padded copy of a short
  /// one, and the exact path behind them.
  fn shim_parse_request_head_indexed(input: &[u8], options: ParseOptions) -> usize {
    let mut slots = HeaderSlots::<16>::new();
    match parse_request_head_indexed(input, &mut slots, options) {
      Ok(Some(head)) => {
        let line = head
          .consumed()
          .wrapping_add(head.request_line().method.len())
          .wrapping_add(head.method_bytes().len())
          .wrapping_add(head.target_bytes().len());
        head.headers().fold(line, |acc, field| {
          acc
            .wrapping_add(field.name_bytes().len())
            .wrapping_add(field.value().len())
        })
      }
      Ok(None) => slots.len(),
      Err(_) => slots.capacity(),
    }
  }
}

no_panic_shim! {
  /// Shim over the response parser, as `shim_parse_request_head_indexed`.
  fn shim_parse_response_head_indexed(input: &[u8], options: ParseOptions) -> usize {
    let mut slots = HeaderSlots::<16>::new();
    match parse_response_head_indexed(input, &mut slots, options) {
      Ok(Some(head)) => head.headers().fold(head.consumed(), |acc, field| {
        acc
          .wrapping_add(field.name_bytes().len())
          .wrapping_add(field.value().len())
      }),
      Ok(None) => slots.len(),
      Err(_) => slots.capacity(),
    }
  }
}

#[test]
fn indexed_head_parsers_are_panic_free() {
  // More than one block, and a value that only the second pass reads.
  assert!(
    shim_parse_request_head_indexed(
      black_box(
        b"GET /a/rather/long/path?with=a&query=in-it HTTP/1.1\r\nHost: www.example.com:8080\r\n\
          Connection: keep-alive\r\nContent-Length: 5\r\n\r\n",
      ),
      black_box(ParseOptions::strict()),
    ) > 16
  );
  assert!(
    shim_parse_request_head_indexed(
      black_box(b"GET /a?b=c HTTP/1.1\r\nHost: h\r\nX-Name: \xc3\xa9\t \r\n\r\n"),
      black_box(ParseOptions::strict()),
    ) > 16
  );
  assert_eq!(
    shim_parse_request_head_indexed(
      black_box(b"GET /a HTTP/1.1\r\nHost: h\r\nno colon\r\n\r\n"),
      black_box(ParseOptions::strict()),
    ),
    16
  );
  assert_eq!(
    shim_parse_request_head_indexed(
      black_box(b"GET /a HTTP/1.1\r\nHost: partial"),
      black_box(ParseOptions::strict()),
    ),
    0
  );

  assert!(
    shim_parse_response_head_indexed(
      black_box(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"),
      black_box(ParseOptions::strict()),
    ) > 16
  );
  assert_eq!(
    shim_parse_response_head_indexed(
      black_box(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"),
      black_box(ParseOptions::strict()),
    ),
    16
  );
}

#[test]
fn stateless_strict_head_parsers_are_panic_free() {
  assert!(
    shim_parse_request_head_into_strict(
      black_box(b"GET /a?b=c HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5, 5\r\n\r\n"),
      black_box(ParseOptions::strict()),
    ) > 16
  );
  assert!(
    shim_parse_request_head_into_strict(
      black_box(b"\r\nCONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n"),
      black_box(ParseOptions::strict()),
    ) > 16
  );
  assert_eq!(
    shim_parse_request_head_into_strict(
      black_box(b"GET /a HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n"),
      black_box(ParseOptions::strict()),
    ),
    16
  );
  assert_eq!(
    shim_parse_request_head_into_strict(
      black_box(b"GET /a HTTP/1.1\r\nHost: partial"),
      black_box(ParseOptions::strict()),
    ),
    0
  );

  assert!(
    shim_parse_response_head_into_strict(
      black_box(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip, chunked\r\n\r\n"),
      black_box(ParseOptions::strict()),
    ) > 16
  );
  assert!(
    shim_parse_response_head_into_strict(
      black_box(b"HTTP/1.1 200 OK\r\nContent-Length: bogus\r\n\r\n"),
      black_box(ParseOptions::strict().with_response_context(ResponseContext::Head)),
    ) > 16
  );
  assert!(
    shim_parse_response_head_into_strict(
      black_box(b"HTTP/1.1 200 Established\r\nTransfer-Encoding: chunked\r\n\r\n"),
      black_box(ParseOptions::strict().with_response_context(ResponseContext::Connect)),
    ) > 16
  );
  assert_eq!(
    shim_parse_response_head_into_strict(
      black_box(b"HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n"),
      black_box(ParseOptions::strict()),
    ),
    16
  );
  assert_eq!(
    shim_parse_response_head_into_strict(black_box(b""), black_box(ParseOptions::strict())),
    0
  );
}

// ── status-line codec ─────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `head::parse_status_line` — the RFC 9112 §4 status-line codec.
  fn shim_parse_status_line(line: &[u8]) -> bool {
    parse_status_line(line).is_ok()
  }
}

#[test]
fn parse_status_line_is_panic_free() {
  assert!(shim_parse_status_line(black_box(b"HTTP/1.1 200 OK\r\n")));
  // §4 keeps the SP even when the reason-phrase is absent.
  assert!(shim_parse_status_line(black_box(b"HTTP/1.1 101 \r\n")));
  // A code that is not exactly three digits, a missing SP, and empty input.
  assert!(!shim_parse_status_line(black_box(b"HTTP/1.1 20 OK\r\n")));
  assert!(!shim_parse_status_line(black_box(b"HTTP/1.1 200\r\n")));
  assert!(!shim_parse_status_line(black_box(b"")));
  // Bare CR inside the line, and a control byte in the reason-phrase.
  assert!(!shim_parse_status_line(black_box(b"HTTP/1.1 200 O\rK\r\n")));
  assert!(!shim_parse_status_line(black_box(
    b"HTTP/1.1 200 O\x00K\r\n"
  )));
}

// ── chunk-size reader ─────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `body::chunked::parse_chunk_size` — the RFC 9112 §7.1
  /// `chunk-size = 1*HEXDIG` reader, including its checked accumulation.
  fn shim_parse_chunk_size(line: &[u8]) -> bool {
    parse_chunk_size(line).is_ok()
  }
}

#[test]
fn parse_chunk_size_is_panic_free() {
  assert!(shim_parse_chunk_size(black_box(b"1a")));
  assert!(shim_parse_chunk_size(black_box(b"0")));
  // Both HEXDIG cases, and a size with a chunk-ext behind it.
  assert!(shim_parse_chunk_size(black_box(b"FfF")));
  assert!(shim_parse_chunk_size(black_box(b"1a;ext=1")));
  // Sixteen hex digits is exactly `u64::MAX`; unlimited leading zeros are legal.
  assert!(shim_parse_chunk_size(black_box(b"ffffffffffffffff")));
  assert!(shim_parse_chunk_size(black_box(b"000000000000000001")));
  // Seventeen significant digits overflow the u64 — Err from the checked
  // accumulation, never a wrap and never a panic.
  assert!(!shim_parse_chunk_size(black_box(b"10000000000000000")));
  // No digit at all, and a non-HEXDIG first byte.
  assert!(!shim_parse_chunk_size(black_box(b"")));
  assert!(!shim_parse_chunk_size(black_box(b"g")));
  assert!(!shim_parse_chunk_size(black_box(b" 1")));
}

// ── stateless chunked decoders ────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `parse_chunk_size` — the stateless RFC 9112 §7.1 chunk-size
  /// line parser across fast and slow paths.
  fn shim_stateless_parse_chunk_size(input: &[u8]) -> u64 {
    match parse_stateless_chunk_size(input) {
      Ok(Some(parsed)) => parsed
        .size()
        .wrapping_add(u64::try_from(parsed.consumed()).unwrap_or(u64::MAX))
        .wrapping_add(u64::from(parsed.is_last())),
      Ok(None) => 0,
      Err(_) => u64::MAX,
    }
  }
}

no_panic_shim! {
  /// Shim over `parse_chunk_data_end` — the stateless RFC 9112 §7.1 trailing
  /// `chunk-data` CRLF validator.
  fn shim_stateless_parse_chunk_data_end(input: &[u8]) -> usize {
    match parse_chunk_data_end(input) {
      Ok(Some(n)) => n,
      Ok(None) => 0,
      Err(_) => usize::MAX,
    }
  }
}

no_panic_shim! {
  /// Shim over `parse_chunk` — the stateless zero-copy RFC 9112 §7.1 chunk
  /// element parser with caller-supplied `max_data` bound.
  fn shim_stateless_parse_chunk(input: &[u8], max_data: usize) -> usize {
    match parse_chunk(input, max_data) {
      Ok(Some(chunk)) => match chunk {
        ParsedChunk::Data(slice) => slice
          .data()
          .len()
          .wrapping_add(slice.consumed())
          .wrapping_add(chunk.consumed()),
        ParsedChunk::Last(last) => last.consumed().wrapping_add(chunk.consumed()),
      },
      Ok(None) => 0,
      Err(H1Error::ChunkTooLarge(limit)) => usize::MAX.wrapping_sub(1).wrapping_sub(limit & 0xff),
      Err(_) => usize::MAX,
    }
  }
}

no_panic_shim! {
  /// Shim over `parse_chunk_trailers_into` — the stateless RFC 9112 §7.1.2
  /// trailer-section parser into `HeaderSlots`, including O(1) indexing,
  /// iteration, and case-insensitive lookup.
  fn shim_stateless_parse_chunk_trailers_into(input: &[u8]) -> usize {
    let mut slots = HeaderSlots::<16>::new();
    match parse_chunk_trailers_into(input, &mut slots) {
      Ok(Some(trailers)) => {
        let mut acc = trailers
          .consumed()
          .wrapping_add(trailers.header_count())
          .wrapping_add(usize::from(trailers.is_empty()));
        if let Some(first) = trailers.get(0) {
          acc = acc
            .wrapping_add(first.name_bytes().len())
            .wrapping_add(first.value().len());
        }
        for field in trailers.headers() {
          acc = acc
            .wrapping_add(field.name().len())
            .wrapping_add(field.name_bytes().len())
            .wrapping_add(field.value().len());
        }
        if let Some(sum) = trailers.header("x-sum") {
          acc = acc.wrapping_add(sum.len());
        }
        for value in trailers.header_all("x-tag") {
          acc = acc.wrapping_add(value.len());
        }
        acc
      }
      Ok(None) => slots.len(),
      Err(_) => slots.capacity(),
    }
  }
}

#[test]
fn stateless_chunked_parsers_are_panic_free() {
  // `parse_chunk_size`: fast path, last-chunk, extensions, >16-digit padding,
  // partial split-CR, bare LF, and overflow.
  assert_eq!(shim_stateless_parse_chunk_size(black_box(b"1a\r\n")), 30);
  assert_eq!(shim_stateless_parse_chunk_size(black_box(b"0\r\n")), 4);
  assert_eq!(
    shim_stateless_parse_chunk_size(black_box(b"5;a=\"x;y\"\r\n")),
    16
  );
  assert_eq!(
    shim_stateless_parse_chunk_size(black_box(b"00000000000000001\r\n")),
    20
  );
  assert_eq!(shim_stateless_parse_chunk_size(black_box(b"5\r")), 0);
  assert_eq!(shim_stateless_parse_chunk_size(black_box(b"")), 0);
  assert_eq!(shim_stateless_parse_chunk_size(black_box(b"5\n")), u64::MAX);
  assert_eq!(
    shim_stateless_parse_chunk_size(black_box(b"10000000000000000\r\n")),
    u64::MAX
  );

  // `parse_chunk_data_end`: CRLF, partial empty/lone-CR, and non-CRLF faults.
  assert_eq!(shim_stateless_parse_chunk_data_end(black_box(b"\r\n")), 2);
  assert_eq!(shim_stateless_parse_chunk_data_end(black_box(b"")), 0);
  assert_eq!(shim_stateless_parse_chunk_data_end(black_box(b"\r")), 0);
  assert_eq!(
    shim_stateless_parse_chunk_data_end(black_box(b"\rX")),
    usize::MAX
  );
  assert_eq!(
    shim_stateless_parse_chunk_data_end(black_box(b"\n")),
    usize::MAX
  );

  // `parse_chunk`: data chunk, last chunk, extensions, partial, `max_data`
  // refusal on the size line, unaddressable size refusal, and early malformed
  // data-CRLF.
  assert_eq!(
    shim_stateless_parse_chunk(black_box(b"5\r\nhello\r\n"), black_box(16)),
    25
  );
  assert_eq!(
    shim_stateless_parse_chunk(black_box(b"0\r\n\r\n"), black_box(0)),
    6
  );
  assert_eq!(
    shim_stateless_parse_chunk(black_box(b"2;e=1\r\nhi\r\n"), black_box(16)),
    24
  );
  assert_eq!(
    shim_stateless_parse_chunk(black_box(b"5\r\nhel"), black_box(16)),
    0
  );
  assert_eq!(
    shim_stateless_parse_chunk(black_box(b"5\r\nhello\r"), black_box(16)),
    0
  );
  assert_eq!(
    shim_stateless_parse_chunk(black_box(b"6\r\n"), black_box(5)),
    usize::MAX - 6
  );
  assert!(
    shim_stateless_parse_chunk(black_box(b"ffffffffffffffff\r\nabc"), black_box(usize::MAX)) > 0
  );
  assert_eq!(
    shim_stateless_parse_chunk(black_box(b"5\r\nhelloX"), black_box(16)),
    usize::MAX
  );
  assert_eq!(
    shim_stateless_parse_chunk(black_box(b"5\r\nhello\rX"), black_box(16)),
    usize::MAX
  );

  // `parse_chunk_trailers_into`: 2-byte empty fast path, multi-line trailers
  // below and above the 64-byte SIMD threshold, partial, bare LF, and obs-fold.
  assert_eq!(
    shim_stateless_parse_chunk_trailers_into(black_box(b"\r\n")),
    3
  );
  assert!(
    shim_stateless_parse_chunk_trailers_into(black_box(
      b"X-Sum: sha256=ok\r\nX-Tag: one\r\nx-tag: two\r\n\r\n"
    )) > 40
  );
  assert!(
    shim_stateless_parse_chunk_trailers_into(black_box(
      b"X-Sum: sha256=0123456789abcdef0123456789abcdef\r\nX-Tag: alpha-beta-gamma\r\n\r\n"
    )) > 70
  );
  assert_eq!(shim_stateless_parse_chunk_trailers_into(black_box(b"")), 0);
  assert_eq!(
    shim_stateless_parse_chunk_trailers_into(black_box(b"\r")),
    0
  );
  assert_eq!(
    shim_stateless_parse_chunk_trailers_into(black_box(b"X-Sum: ok\r\n")),
    0
  );
  assert_eq!(
    shim_stateless_parse_chunk_trailers_into(black_box(b"\n")),
    16
  );
  assert_eq!(
    shim_stateless_parse_chunk_trailers_into(black_box(b" X-Fold: bad\r\n\r\n")),
    16
  );
}

// ── head digest ───────────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `connection::head_digest` — the FNV-1a fold a connection keeps
  /// of the head that armed it.
  ///
  /// Returns the digest rather than a `bool`, so the fold cannot be dropped as
  /// dead: a call whose result is unused takes the shim's body with it and
  /// proves nothing.
  fn shim_head_digest(block: &[u8]) -> u64 {
    head_digest(block)
  }
}

#[test]
fn head_digest_is_panic_free() {
  // FNV-1a's offset basis: the zero-iteration fold, which is the shape an empty
  // slice takes and the one a loop bound could get wrong.
  assert_eq!(shim_head_digest(black_box(b"")), 0xcbf2_9ce4_8422_2325);

  // The production input, and the only shape that reaches this function for
  // real: a conforming RFC 9110 §7.8 upgrade head, terminator included.
  const UPGRADE: &[u8] = b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n\
Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n";
  const OTHER: &[u8] = b"GET /other HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\n\
Connection: Upgrade\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n";
  assert_ne!(
    shim_head_digest(black_box(UPGRADE)),
    shim_head_digest(black_box(OTHER))
  );

  // FULL SCALE, which is the point of this shim: the head scanner caps a block
  // at `MAX_HEAD_BYTES`, so this is the longest fold production can ask for, and
  // a twenty-byte fixture proves the least of it. The bound is the SCANNER's
  // rather than this loop's, so one byte past the cap is exercised too — the
  // fold itself has no length rule to break.
  let mut block = [0u8; MAX_HEAD_BYTES + 1];
  for (i, slot) in block.iter_mut().enumerate() {
    // Every one of the 256 byte values, so the XOR runs over the whole range
    // rather than over ASCII alone.
    *slot = u8::try_from(i % 256).unwrap_or_default();
  }
  assert_ne!(
    shim_head_digest(black_box(block.get(..MAX_HEAD_BYTES).unwrap_or_default())),
    shim_head_digest(black_box(block.as_slice()))
  );
  // All-`0xff` against all-zero at the same scale: the multiply's high bits are
  // what wrap, and a constant input is where a checked multiply would be easiest
  // for the optimizer to prove away — and hardest to notice if it had not.
  assert_ne!(
    shim_head_digest(black_box([0xffu8; MAX_HEAD_BYTES].as_slice())),
    shim_head_digest(black_box([0x00u8; MAX_HEAD_BYTES].as_slice()))
  );
}

// ── owned head ────────────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `OwnedHead::view` — the view rebuilt over an owned copy of a
  /// head — and the field walk a `header` lookup runs over it.
  ///
  /// Returns the length of the value found rather than a `bool`, so the walk
  /// cannot be dropped as dead.
  fn shim_owned_head_view(owned: &OwnedHead, name: &str) -> Option<usize> {
    owned.view().header(name).map(<[u8]>::len)
  }
}

#[test]
fn owned_head_view_is_panic_free() {
  // Built outside the shim: `OwnedHead::from` and `OwnedHead::clone` allocate,
  // which is why they are the recorded absences in the module doc rather than
  // shims of their own.
  const HEAD: &[u8] = b"GET /chat HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\
X-Raw: caf\xC3\xA9\r\n\r\n";
  let owned = OwnedHead::from(scan_head(HEAD).expect("a well-formed head"));
  assert_eq!(
    shim_owned_head_view(black_box(&owned), black_box("host")),
    Some(11)
  );
  // Case-insensitive, and an `obs-text` value, which is bytes rather than text.
  assert_eq!(
    shim_owned_head_view(black_box(&owned), black_box("X-RAW")),
    Some(5)
  );
  // A name no line carries, and the empty name: the walk ends, never a panic.
  assert_eq!(
    shim_owned_head_view(black_box(&owned), black_box("missing")),
    None
  );
  assert_eq!(shim_owned_head_view(black_box(&owned), black_box("")), None);
}

// ── the reversible server mode edge ───────────────────────────────────────────

no_panic_shim! {
  /// Shim over `Connection<Server, General>::into_tunnel_with` with a trivial
  /// step: the transition's gates, run from a borrow, the commit, and the
  /// hand-back on either refusal.
  ///
  /// The step commits or refuses on `commit`, which the caller makes opaque, so
  /// both of its outcomes are compiled; a connection that fails a gate reaches
  /// the third. Returns which of the three happened, so no arm can be dropped as
  /// dead.
  fn shim_into_tunnel_with(
    connection: h1_proto::Connection<h1_proto::Server, h1_proto::General>,
    commit: bool,
  ) -> u8 {
    match connection.into_tunnel_with(|_tunnel| if commit { Ok(0u8) } else { Err(()) }) {
      Ok(committed) => committed,
      Err((_, h1_proto::TunnelWithRefused::Transition(_))) => 1,
      Err((_, h1_proto::TunnelWithRefused::Step(()))) => 2,
    }
  }
}

/// A server connection that has read `request` whole and owes its answer,
/// which is where `into_tunnel_with` is called.
///
/// Built outside the shim: reading a request is the receive FSM, which the
/// `handle_step` smoke below runs and no shim can hold.
fn server_after(request: &[u8]) -> h1_proto::Connection<h1_proto::Server, h1_proto::General> {
  let mut connection = h1_proto::Connection::<h1_proto::Server, h1_proto::General>::new();
  {
    let mut items = connection.handle(request);
    while items.next().expect("a well-formed request").is_some() {}
  }
  connection
}

#[test]
fn into_tunnel_with_is_panic_free() {
  const UPGRADE: &[u8] =
    b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
  const NO_OFFER: &[u8] = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  // Every gate passes, and the step commits.
  assert_eq!(
    shim_into_tunnel_with(black_box(server_after(UPGRADE)), black_box(true)),
    0
  );
  // Every gate passes, and the step refuses: the connection comes back.
  assert_eq!(
    shim_into_tunnel_with(black_box(server_after(UPGRADE)), black_box(false)),
    2
  );
  // A request that offered nothing, and no request at all: a gate refuses, and
  // the step never runs.
  assert_eq!(
    shim_into_tunnel_with(black_box(server_after(NO_OFFER)), black_box(true)),
    1
  );
  let idle = h1_proto::Connection::<h1_proto::Server, h1_proto::General>::new();
  assert_eq!(shim_into_tunnel_with(black_box(idle), black_box(true)), 1);
}

no_panic_shim! {
  /// Shim over `Connection<Server, General>::head_is_current`: the comparison
  /// of the head's exchange with the current one and, behind a recorded
  /// upgrade offer, the digest of the head's block against the one the
  /// connection kept.
  fn shim_head_is_current(
    connection: &h1_proto::Connection<h1_proto::Server, h1_proto::General>,
    head: &h1_proto::HeadView<'_>,
  ) -> bool {
    connection.head_is_current(head)
  }
}

/// A server connection that has read `request` whole, and the head its pump
/// handed out. Built outside the shim, for the reason `server_after` gives.
fn server_and_head(
  request: &[u8],
) -> (
  h1_proto::Connection<h1_proto::Server, h1_proto::General>,
  h1_proto::HeadView<'_>,
) {
  let mut connection = h1_proto::Connection::<h1_proto::Server, h1_proto::General>::new();
  let mut head = None;
  {
    let mut items = connection.handle(request);
    while let Some(item) = items.next().expect("a well-formed request") {
      if let h1_proto::Item::Head { view, .. } = item {
        head = Some(view);
      }
    }
  }
  (connection, head.expect("a request head"))
}

#[test]
fn head_is_current_is_panic_free() {
  const UPGRADE: &[u8] =
    b"GET /chat HTTP/1.1\r\nHost: h\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
  const NO_OFFER: &[u8] = b"GET / HTTP/1.1\r\nHost: h\r\n\r\n";
  const LENGTH_0: &[(&str, &[u8])] = &[("Content-Length", b"0")];
  // The current exchange recorded an upgrade offer, so its own head is held to
  // the digest, and passes.
  let (offered, offered_head) = server_and_head(UPGRADE);
  assert!(shim_head_is_current(
    black_box(&offered),
    black_box(&offered_head)
  ));
  // An ordinary request recorded none, so no digest is read.
  let (ordinary, ordinary_head) = server_and_head(NO_OFFER);
  assert!(shim_head_is_current(
    black_box(&ordinary),
    black_box(&ordinary_head)
  ));
  // A stale head: its exchange was answered and settled, and the connection
  // has read the next request, byte for byte the same.
  let (mut answered, stale) = server_and_head(UPGRADE);
  let mut out = [0u8; 64];
  answered
    .send_response(200, b"OK", LENGTH_0, BodyPlan::None, &mut out)
    .expect("a bodiless final response");
  {
    let mut items = answered.handle(UPGRADE);
    while items.next().expect("a well-formed request").is_some() {}
  }
  assert!(!shim_head_is_current(
    black_box(&answered),
    black_box(&stale)
  ));
}

// ── the zero-copy body framing ────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `Connection<Server, General>::send_body_framing`: the body
  /// gate, the three plans' arms, the chunk-size line a chunked body opens a
  /// chunk with, and the commit.
  ///
  /// Answers the call's own result, which tells a framing apart from every
  /// error, so no arm can be dropped as dead.
  fn shim_send_body_framing_server(
    connection: &mut h1_proto::Connection<h1_proto::Server, h1_proto::General>,
    n: u64,
    out: &mut [u8],
  ) -> Result<PayloadFraming, Error> {
    connection.send_body_framing(n, out)
  }
}

no_panic_shim! {
  /// The same call on the CLIENT role, the one that compiles the body gate's
  /// branch for a request body whose response was refused.
  fn shim_send_body_framing_client(
    connection: &mut h1_proto::Connection<h1_proto::Client, h1_proto::General>,
    n: u64,
    out: &mut [u8],
  ) -> Result<PayloadFraming, Error> {
    connection.send_body_framing(n, out)
  }
}

/// What a chunked message announces (RFC 9112 §6.1).
const CHUNKED: &[(&str, &[u8])] = &[("Transfer-Encoding", b"chunked")];

/// A server with a chunked response body in flight, which is where
/// `send_body_framing` is called. Built outside the shim, for the reason
/// `server_after` gives.
fn server_sending_chunks() -> h1_proto::Connection<h1_proto::Server, h1_proto::General> {
  let mut connection = server_after(b"GET / HTTP/1.1\r\nHost: h\r\n\r\n");
  let mut head = [0u8; 64];
  connection
    .send_response(200, b"OK", CHUNKED, BodyPlan::Chunked, &mut head)
    .expect("a chunked response head");
  connection
}

/// A client with a chunked request body in flight, built the same way.
fn client_sending_chunks() -> h1_proto::Connection<h1_proto::Client, h1_proto::General> {
  const REQUEST: &[(&str, &[u8])] = &[("Host", b"h"), ("Transfer-Encoding", b"chunked")];
  const ORIGIN: Target<'static> = Target::Origin {
    path_and_query: "/",
  };
  let mut connection = h1_proto::Connection::<h1_proto::Client, h1_proto::General>::new();
  let mut head = [0u8; 128];
  connection
    .open_request("POST", &ORIGIN, REQUEST, BodyPlan::Chunked, &mut head)
    .expect("a chunked request head");
  connection
}

#[test]
fn send_body_framing_is_panic_free() {
  const NOTHING: PayloadFraming = PayloadFraming {
    prefix: 0,
    suffix: b"",
  };
  let mut server = server_sending_chunks();
  let mut client = client_sending_chunks();
  // Two bytes hold no chunk line, and eighteen hold the widest, `u64::MAX`'s.
  let mut short = [0u8; 2];
  let mut room = [0u8; 18];
  // Each `n` against both: zero octets frame nothing, and otherwise the line
  // either fits or is refused with its exact length.
  for (n, in_short, in_room) in [
    (0, Ok(NOTHING), Ok(NOTHING)),
    (
      1,
      Err(Error::BufferTooSmall { need: 3, have: 2 }),
      Ok(PayloadFraming {
        prefix: 3,
        suffix: b"\r\n",
      }),
    ),
    (
      u64::MAX,
      Err(Error::BufferTooSmall { need: 18, have: 2 }),
      Ok(PayloadFraming {
        prefix: 18,
        suffix: b"\r\n",
      }),
    ),
  ] {
    assert_eq!(
      shim_send_body_framing_server(black_box(&mut server), black_box(n), black_box(&mut short)),
      in_short,
      "server, {n:#x}"
    );
    assert_eq!(
      shim_send_body_framing_server(black_box(&mut server), black_box(n), black_box(&mut room)),
      in_room,
      "server, {n:#x}"
    );
    assert_eq!(
      shim_send_body_framing_client(black_box(&mut client), black_box(n), black_box(&mut short)),
      in_short,
      "client, {n:#x}"
    );
    assert_eq!(
      shim_send_body_framing_client(black_box(&mut client), black_box(n), black_box(&mut room)),
      in_room,
      "client, {n:#x}"
    );
  }
}

// ── the inbound body budget's four leaves ─────────────────────────────────────
//
// The four pure functions the module doc's Coverage paragraph names as
// carrying the whole of the bound's arithmetic.
//
// Each shim returns a value derived from its result, so nothing here can be
// dropped as dead: a call whose answer is unused takes the shim's body with it
// and proves nothing.
//
// THE HONEST LIMIT of what these four prove, recorded here because this is
// where the claim is made. `no-panic` proves the absence of PANICS, not the
// absence of wrong answers, and this workspace has no `[profile]` section — so
// release builds run with `overflow-checks = false` and a bare `received + n`
// is a wrapping add with no panic edge at all. Replacing `charge`'s
// `checked_add` with one therefore LINKS CLEAN; what catches it is the
// `charge(u64::MAX, 1, u64::MAX)` assertion below (the wrap answers 0, which
// the comparison then admits) and `clippy::arithmetic_side_effects` at
// `src/lib.rs`. Both were run. What the link proof adds on top is that no
// indexing, `unwrap` or checked-arithmetic panic survives into the leaves —
// injecting `received.checked_add(n).unwrap()` fails the link naming
// `shim_charge`, which is the check that these shims are not vacuous.

no_panic_shim! {
  /// Shim over `body::charge` — the checked accumulation that IS the bound.
  fn shim_charge(received: u64, n: u64, limit: u64) -> u64 {
    // `u64::MAX` stands for the refusal, so both arms carry the computation out.
    charge(received, n, limit).unwrap_or(u64::MAX)
  }
}

no_panic_shim! {
  /// Shim over `body::overruns` — the declared-count early-exit test.
  fn shim_overruns(declared: u64, headroom: u64) -> bool {
    overruns(declared, headroom)
  }
}

no_panic_shim! {
  /// Shim over `body::widen` — the saturating slice-length conversion.
  fn shim_widen(n: usize) -> u64 {
    widen(n)
  }
}

no_panic_shim! {
  /// Shim over `body::headroom` — what is left of a limit.
  fn shim_headroom(received: u64, limit: u64) -> u64 {
    headroom(received, limit)
  }
}

#[test]
fn the_body_budget_leaves_are_panic_free() {
  // `charge`: under, exactly at, and past the ceiling, plus the overflow the
  // `checked_add` exists for — a bare `+` would wrap `u64::MAX + 1` to 0 and
  // admit it.
  assert_eq!(shim_charge(black_box(0), black_box(10), black_box(10)), 10);
  assert_eq!(shim_charge(black_box(4), black_box(5), black_box(10)), 9);
  assert_eq!(
    shim_charge(black_box(10), black_box(1), black_box(10)),
    u64::MAX
  );
  assert_eq!(
    shim_charge(black_box(u64::MAX), black_box(1), black_box(u64::MAX)),
    u64::MAX
  );
  // A zero ceiling, which is the "refuse every message that carries content"
  // setting, and a zero-length charge against it, which is not content.
  assert_eq!(shim_charge(black_box(0), black_box(0), black_box(0)), 0);
  assert_eq!(
    shim_charge(black_box(0), black_box(1), black_box(0)),
    u64::MAX
  );
  // An unbounded ceiling, where the sum is the only thing that can go wrong.
  assert_eq!(
    shim_charge(black_box(u64::MAX - 1), black_box(1), black_box(u64::MAX)),
    u64::MAX
  );

  // `overruns`: strict, at both edges and at the extremes.
  assert!(!shim_overruns(black_box(10), black_box(10)));
  assert!(shim_overruns(black_box(11), black_box(10)));
  assert!(!shim_overruns(black_box(0), black_box(0)));
  assert!(shim_overruns(black_box(u64::MAX), black_box(0)));
  assert!(!shim_overruns(black_box(u64::MAX), black_box(u64::MAX)));

  // `widen`: the identity range and the saturating end.
  assert_eq!(shim_widen(black_box(0)), 0);
  assert_eq!(shim_widen(black_box(1)), 1);
  assert_eq!(shim_widen(black_box(usize::MAX)), u64::MAX);

  // `headroom`: the subtraction, its zero, and the underflow it saturates.
  assert_eq!(shim_headroom(black_box(4), black_box(10)), 6);
  assert_eq!(shim_headroom(black_box(10), black_box(10)), 0);
  assert_eq!(shim_headroom(black_box(11), black_box(10)), 0);
  assert_eq!(shim_headroom(black_box(0), black_box(u64::MAX)), u64::MAX);
}

// ── request-line codec ────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `head::parse_request_line` — the RFC 9112 §3 request-line codec,
  /// whose absolute-form and target validators are `uri-proto`'s.
  fn shim_parse_request_line(line: &[u8]) -> bool {
    parse_request_line(line).is_ok()
  }
}

#[test]
fn parse_request_line_is_panic_free() {
  // All four §3.2 target forms.
  assert!(shim_parse_request_line(black_box(
    b"GET /a?b=c HTTP/1.1\r\n"
  )));
  assert!(shim_parse_request_line(black_box(
    b"GET http://example.com/ HTTP/1.1\r\n"
  )));
  assert!(shim_parse_request_line(black_box(
    b"CONNECT example.com:443 HTTP/1.1\r\n"
  )));
  assert!(shim_parse_request_line(black_box(
    b"OPTIONS * HTTP/1.1\r\n"
  )));
  // The IP-literal authority shapes, which reach the IPv6 and IPvFuture
  // validators in `uri-proto`.
  assert!(shim_parse_request_line(black_box(
    b"CONNECT [::1]:443 HTTP/1.1\r\n"
  )));
  assert!(shim_parse_request_line(black_box(
    b"GET http://[2001:db8::1]/x HTTP/1.1\r\n"
  )));
  // Truncated, unterminated, and empty — Err, never a panic.
  assert!(!shim_parse_request_line(black_box(b"GET /\r\n")));
  assert!(!shim_parse_request_line(black_box(b"GET / HTTP/1.1")));
  assert!(!shim_parse_request_line(black_box(b"")));
  // A version outside 1.x, and a non-token method: both Err.
  assert!(!shim_parse_request_line(black_box(b"GET / HTTP/2.0\r\n")));
  assert!(!shim_parse_request_line(black_box(
    b"G\x00T / HTTP/1.1\r\n"
  )));
  // Bare LF inside the line, a malformed IP-literal, and a non-UTF-8 target.
  assert!(!shim_parse_request_line(black_box(b"GET / HTTP/1.1\n")));
  assert!(!shim_parse_request_line(black_box(
    b"CONNECT [::::]:443 HTTP/1.1\r\n"
  )));
  assert!(!shim_parse_request_line(black_box(
    b"GET /\xff HTTP/1.1\r\n"
  )));
}

// ── the request-target's parts and the RFC 9112 §3.3 target URI ───────────────

no_panic_shim! {
  /// Shim over `Target::{scheme, authority, path_and_query}` and `target_uri`.
  fn shim_target_uri_parts(
    target: &Target<'_>,
    host: Option<&str>,
    scheme: &str,
  ) -> ([Option<usize>; 3], (usize, usize, usize)) {
    let parts = [
      target.scheme().map(str::len),
      target.authority().map(str::len),
      target.path_and_query().map(str::len),
    ];
    let uri = target_uri(target, host, scheme);
    (
      parts,
      (
        uri.scheme().len(),
        uri.authority().len(),
        uri.path_and_query().len(),
      ),
    )
  }
}

/// The three accessors and `target_uri` over one target: the parts, and the
/// target URI recombined.
fn target_uri_run<'a>(
  target: &Target<'a>,
  host: Option<&'a str>,
  scheme: &'a str,
) -> ([Option<&'a str>; 3], String) {
  let parts = [target.scheme(), target.authority(), target.path_and_query()];
  (parts, target_uri(target, host, scheme).to_string())
}

#[test]
fn target_uri_is_panic_free() {
  for (target, host, parts, recombined) in [
    // Every form, the absolute-form in each shape its split takes: a path and
    // a query, a bare query, and an upper-case scheme with an IP-literal
    // authority and nothing behind it.
    (
      Target::Origin {
        path_and_query: "/a?b",
      },
      Some("h"),
      [None, None, Some("/a?b")],
      "http://h/a?b",
    ),
    (
      Target::Absolute {
        uri: "http://h:8080/p?q",
      },
      Some("ignored"),
      [Some("http"), Some("h:8080"), Some("/p?q")],
      "http://h:8080/p?q",
    ),
    (
      Target::Absolute { uri: "http://h?q" },
      None,
      [Some("http"), Some("h"), Some("?q")],
      "http://h?q",
    ),
    (
      Target::Absolute {
        uri: "HTTPS://[2001:db8::1]",
      },
      None,
      [Some("HTTPS"), Some("[2001:db8::1]"), Some("")],
      "HTTPS://[2001:db8::1]",
    ),
    (
      Target::Authority { host_port: "h:443" },
      Some("ignored"),
      [None, Some("h:443"), None],
      "http://h:443",
    ),
    (
      Target::Asterisk,
      Some("h:8080"),
      [None, None, None],
      "http://h:8080",
    ),
    // No `Host` and an empty one, each the empty authority, and an `Absolute`
    // built by hand with no `://` to split at.
    (Target::Asterisk, None, [None, None, None], "http://"),
    (
      Target::Origin {
        path_and_query: "/",
      },
      Some(""),
      [None, None, Some("/")],
      "http:///",
    ),
    (
      Target::Absolute { uri: "example.com" },
      Some("ignored"),
      [None, None, None],
      "http://",
    ),
  ] {
    let built = target_uri(&target, host, "http");
    assert_eq!(
      shim_target_uri_parts(black_box(&target), black_box(host), black_box("http")),
      (
        parts.map(|p| p.map(str::len)),
        (
          built.scheme().len(),
          built.authority().len(),
          built.path_and_query().len(),
        ),
      ),
      "{target:?}"
    );
    assert_eq!(
      target_uri_run(black_box(&target), black_box(host), black_box("http")),
      (parts, String::from(recombined)),
      "{target:?}"
    );
  }
}

// ── slice status-head encoder ─────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `head::encode::encode_status_head_slice` — the single-pass slice
  /// response-head encoder using checked bulk `copy_from_slice` and fixed-width
  /// array writes.
  fn shim_encode_status_head_slice(
    code: u16,
    reason: &[u8],
    headers: &[(&str, &[u8])],
    out: &mut [u8],
  ) -> Result<usize, Error> {
    encode_status_head_slice(code, reason, headers, out)
  }
}

#[test]
fn encode_status_head_slice_is_panic_free() {
  const HEADERS: &[(&str, &[u8])] = &[("Content-Length", b"0"), ("Server", b"fulmar")];
  const EXPECTED_NEED: usize =
    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nServer: fulmar\r\n\r\n".len();
  const BAD_NAME: &[(&str, &[u8])] = &[("Bad Name", b"x")];
  const BAD_VALUE: &[(&str, &[u8])] = &[("X-Test", b"bad\r\nvalue")];
  let mut room = [0u8; 128];
  let mut short = [0u8; 8];
  let mut empty = [0u8; 0];

  assert_eq!(
    shim_encode_status_head_slice(
      black_box(200),
      black_box(b"OK"),
      black_box(HEADERS),
      black_box(&mut room),
    ),
    Ok(EXPECTED_NEED)
  );
  assert_eq!(
    shim_encode_status_head_slice(
      black_box(101),
      black_box(b""),
      black_box(&[]),
      black_box(&mut room),
    ),
    Ok(b"HTTP/1.1 101 \r\n\r\n".len())
  );
  assert_eq!(
    shim_encode_status_head_slice(
      black_box(200),
      black_box(b"OK"),
      black_box(HEADERS),
      black_box(&mut short),
    ),
    Err(Error::BufferTooSmall {
      need: EXPECTED_NEED,
      have: 8,
    })
  );
  assert_eq!(
    shim_encode_status_head_slice(
      black_box(200),
      black_box(b"OK"),
      black_box(HEADERS),
      black_box(&mut empty),
    ),
    Err(Error::BufferTooSmall {
      need: EXPECTED_NEED,
      have: 0,
    })
  );
  assert!(
    shim_encode_status_head_slice(
      black_box(999),
      black_box(b"Odd"),
      black_box(HEADERS),
      black_box(&mut room),
    )
    .is_err()
  );
  assert!(
    shim_encode_status_head_slice(
      black_box(200),
      black_box(b"Bad\r\n"),
      black_box(HEADERS),
      black_box(&mut room),
    )
    .is_err()
  );
  assert!(
    shim_encode_status_head_slice(
      black_box(200),
      black_box(b"OK"),
      black_box(BAD_NAME),
      black_box(&mut room),
    )
    .is_err()
  );
  assert!(
    shim_encode_status_head_slice(
      black_box(200),
      black_box(b"OK"),
      black_box(BAD_VALUE),
      black_box(&mut room),
    )
    .is_err()
  );
}

// ── request-head encoder ──────────────────────────────────────────────────────
//
// NOTE — the encoder is NOT wrapped in `#[no_panic]`: its own field walk is a
// `&mut dyn FnMut` visitor written into a `&mut dyn Sink`, two indirections
// that a shim cannot see through. The smoke runs both passes in release.

fn encode_request_head_run(
  method: &str,
  target: &Target<'_>,
  headers: &[(&str, &[u8])],
  out: &mut [u8],
) -> bool {
  encode_request_head(method, target, headers, out).is_ok()
}

#[test]
fn encode_request_head_runs_clean() {
  const ORIGIN: Target<'static> = Target::Origin {
    path_and_query: "/",
  };
  const AUTHORITY: Target<'static> = Target::Authority {
    host_port: "example.com:443",
  };
  let headers: &[(&str, &[u8])] = &[("Host", b"example.com")];
  let mut out = [0u8; 128];

  assert!(encode_request_head_run(
    black_box("GET"),
    black_box(&ORIGIN),
    black_box(headers),
    black_box(&mut out)
  ));
  assert!(encode_request_head_run(
    black_box("CONNECT"),
    black_box(&AUTHORITY),
    black_box(headers),
    black_box(&mut out)
  ));
  // No fields at all.
  assert!(encode_request_head_run(
    black_box("GET"),
    black_box(&ORIGIN),
    black_box(&[]),
    black_box(&mut out)
  ));
  // A buffer too small for the head, and one with no room at all: `need` is
  // computed and the buffer left untouched — Err, never a panic.
  assert!(!encode_request_head_run(
    black_box("GET"),
    black_box(&ORIGIN),
    black_box(headers),
    black_box(&mut out[..8])
  ));
  assert!(!encode_request_head_run(
    black_box("GET"),
    black_box(&ORIGIN),
    black_box(headers),
    black_box(&mut [])
  ));
  // A method that is not a token, and a field value carrying a control byte.
  assert!(!encode_request_head_run(
    black_box("G T"),
    black_box(&ORIGIN),
    black_box(headers),
    black_box(&mut out)
  ));
  assert!(!encode_request_head_run(
    black_box("GET"),
    black_box(&ORIGIN),
    black_box(&[("Host", b"exa\x00mple")]),
    black_box(&mut out)
  ));
}

// ── head scan ─────────────────────────────────────────────────────────────────
//
// NOTE — the head scan is NOT wrapped in `#[no_panic]`. `scan_head` calls
// through the line delimiter, the shared field-line validator, the RFC 9110
// §5.6 grammar validators and the key-field recorder — a call tree whose depth
// prevents full inlining into a single shim, held by the lint wall instead
// (see the module doc's Coverage paragraph). The smoke below still *runs* the
// path in release so any panic would surface as a test failure.

fn scan_head_run(head: &[u8]) -> bool {
  match scan_head(head) {
    Err(_) => true, // a grammar violation is not a panic
    Ok(view) => {
      // The view re-walks the block on demand, so the walk is the other half of
      // the path and has to be driven here.
      for (name, value) in view.headers() {
        let _ = (name, value);
      }
      let _ = view.header("host");
      let _ = view.field_count();
      true
    }
  }
}

#[test]
fn scan_head_runs_clean() {
  // A whole head, its start-line delimited and its two field lines validated.
  assert!(scan_head_run(black_box(
    b"GET / HTTP/1.1\r\nHost: example.com\r\nContent-Length: 0\r\n\r\n"
  )));
  // A response head — the scanner does not parse either start line.
  assert!(scan_head_run(black_box(
    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
  )));
  // Repeated and empty-valued fields, which the key-field recorder counts.
  assert!(scan_head_run(black_box(
    b"GET / HTTP/1.1\r\nHost:\r\nX-A: 1\r\nX-A: 2\r\n\r\n"
  )));
  // Blocks that never terminate, start empty, or fold — Err, never a panic.
  assert!(scan_head_run(black_box(
    b"GET / HTTP/1.1\r\nHost: example.com\r\n"
  )));
  assert!(scan_head_run(black_box(b"\r\n\r\n")));
  assert!(scan_head_run(black_box(
    b"GET / HTTP/1.1\r\nHost: a\r\n b\r\n\r\n"
  )));
  assert!(scan_head_run(black_box(b"")));
  // Garbage.
  assert!(scan_head_run(black_box(&[
    0xff, 0xfe, 0x0d, 0x0a, 0x0d, 0x0a
  ])));
}

// ── connection handle + drain (server role) ───────────────────────────────────

/// One full receive step: `handle` → drain items → drain events.
///
/// NOTE — this path is NOT wrapped in `#[no_panic]`, for the same kind of
/// reason as `scan_head`'s (see its note above): the call tree fans out too
/// far to inline into one shim — here, across the whole receive FSM. Held by
/// the lint wall; this smoke still *runs* the path in release so any panic
/// would surface as a test failure.
fn handle_step(
  conn: &mut h1_proto::Connection<h1_proto::Server, h1_proto::General>,
  bytes: &[u8],
) -> bool {
  {
    let mut items = conn.handle(bytes);
    loop {
      match items.next() {
        Ok(None) => break,
        Ok(Some(_)) => {}
        Err(_) => break, // protocol error, not a panic
      }
    }
  }
  while conn.poll_event().is_some() {}
  let _ = conn.wants_read();
  true
}

#[test]
fn connection_handle_step_runs_clean() {
  use h1_proto::{Connection, General, Server};
  let mut conn = Connection::<Server, General>::new();

  // A whole exchange: a chunked request head, one chunk, the last chunk and an
  // empty trailer section.
  assert!(handle_step(
    black_box(&mut conn),
    black_box(b"POST / HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n")
  ));
  assert!(handle_step(
    black_box(&mut conn),
    black_box(b"5\r\nhello\r\n")
  ));
  assert!(handle_step(black_box(&mut conn), black_box(b"0\r\n\r\n")));

  // A partial head — must not panic.
  let mut conn = Connection::<Server, General>::new();
  assert!(handle_step(black_box(&mut conn), black_box(b"GET / HTTP")));
  assert!(handle_step(black_box(&mut conn), black_box(b"")));
  // Garbage.
  let mut conn = Connection::<Server, General>::new();
  assert!(handle_step(
    black_box(&mut conn),
    black_box(&[0xff, 0xfe, 0x00, 0x0d, 0x0a])
  ));
}

// ── the lie-check: this file's own guard against going vacuous ────────────────
//
// PERMANENT: the vacuous-proof failure mode the module doc's `black_box`
// section describes is silent by construction, and this is the check that it
// has not happened here. The file carries a shim that MUST NOT link — see
// `shim_lie` below for how — and CI asserts that the build FAILS (the
// `no-panic` job in `.github/workflows/ci.yml`); a green build there is the
// report that the guard has stopped working.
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
  assert_eq!(shim_lie(black_box(b"x")), b'x');
}
