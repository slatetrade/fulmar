//! Link-time panic-freedom verification for this crate's hot leaf paths.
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
//! Coverage: `parameterised_list`, `parse_qvalue`, `weight_for`,
//! `media::accept`, `parse_http_date`, `format_imf_fixdate`,
//! `HttpDate::from_unix_seconds`,
//! `parse_retry_after_from`, `RetryAfter::seconds_from`,
//! `EntityTag::parse`, `TagList::parse`, `RangesSpecifier::parse`,
//! `RangesSpecifier::resolve`, `ContentRange::parse`, `ContentRange::encode`,
//! `auth::auth_param`, `auth::token68_end`, `auth::credentials`,
//! `auth::challenges`, `auth::auth_info`, `negotiation::accept_encoding`,
//! `negotiation::accept_language`, `negotiation::accept_charset`,
//! `negotiation::vary`, `negotiation::encoding_acceptability`,
//! `multipart::Framer`, `range::multipart::ByteRangesReader`,
//! `media::mime_content_type`, `method::is_safe`, `method::is_idempotent`,
//! `redirect::method_after`, `redirect::keeps_field`,
//! `grammar::comment_end`, `range::AcceptRanges`,
//! `forwarding::is_connection_specific`, `forwarding::parse_max_forwards`, `forwarding::MaxForwards::decide`,
//! `forwarding::via`, `alt_svc::alt_svc`, `te::SenderTe`, `grammar::validate_field_value`,
//! `grammar::is_valid_authority`,
//! `grammar::is_valid_path_and_query`, `grammar::is_valid_query`,
//! `priority::Priority::parse`, and `priority::Priority::format_into` are each
//! link-checked via `#[no_panic]` shims — the join-aware RFC 9110 §5.6.1 list
//! walk, whose cursors run over
//! borrowed field lines the caller supplies, whose member boundaries cross the
//! §5.2 join, and whose `parameter` production is chosen per field (§5.6.6's or
//! §10.1.4's) and driven here as an OPAQUE argument so that both arms are proved
//! rather than one folded away;
//! the §12.4.2 `qvalue` reader, whose position-scaled accumulation is this
//! crate's only checked accumulation; the §12.5.1 weight selection, driven over
//! the whole walk (the field's lines and the §5.2 join between them, the range
//! iterator, each range's parameter walk and the candidate's, and the bounded
//! per-instance match between the two), and that range walk on its own, over
//! the adapter the list walk's shim uses; §5.6.7's two halves — the reader, three
//! fixed-column walks over an input whose length it fixes itself plus the epoch
//! conversion behind them, and the writer, whose one bounds check stands
//! between a caller's buffer and twenty-nine bytes; the way into an `HttpDate`
//! from a clock, a range check in front of a floor split and the calendar
//! behind it; §10.2.3's `Retry-After`, a split on all digits in front of a
//! checked fold and §5.6.7's reader, and the wait it names counted from a
//! receipt instant by an exact difference behind a floor; and §11's
//! authentication leaves — the `auth-param` production with its `BWS`, the
//! `token68` run behind it, and the three entry points that read one
//! credential, a list of challenges, and a bare parameter list. Then §12.5's
//! four negotiation fields whose element carries no parameters, and §12.5.3's
//! acceptability rules over one of them. Then RFC 2046 §5.1's multipart framer:
//! both of its feeds, the carry and the scratch head, through the one
//! instantiation its event code needs. And the `multipart/byteranges` reader
//! built on that framer, whose parts come back by their offsets into the body.
//! And RFC 2045 §5.1's `Content-Type` reader, the function that reader and any
//! other reader of a MIME body part share, over the line-break refusal in front
//! of its walk and the RFC 822 lexis behind it. And RFC 9110 §9.2's two method
//! tables, each a comparison of the method token against the methods RFC 9110
//! defines. And §15.4's two redirect rules, a match on the status and
//! comparisons of the method token or of a field name against fixed lists. And
//! §5.6.5's comment walk, whose nesting is a bounded counter
//! rather than a recursion. And §14.3's `Accept-Ranges`, its parse and the
//! second walk of the field's lines that hands its units back. And §7.6.1's
//! `Connection`, as a comparison of a field's name with the options its lines
//! list. And §7.6.2's
//! `Max-Forwards`: the reader's checked fold, and the forwarding rule's checked
//! decrement and clamp. And §7.6.3's `Via` walk, whose members end at a comma
//! the comment reader has not claimed. And §10.1.4's `TE` as a sender may write
//! it: the member walk across the field's lines, the weight read by the
//! §12.4.2 reader above, and a quoted value carried across the §5.2 join, an
//! escape pending at the line's end included. And the three request-target
//! validators in `grammar` (`is_valid_authority`, `is_valid_path_and_query`,
//! `is_valid_query`), delegated to `uri_proto::validate` (`host_port`,
//! `origin_form`, `query`), whose byte-indexed scans carry no `core::str`
//! pattern panics.
//!
//! **What that list does NOT cover is named where the shims are, not left to
//! be inferred from its absence.** The `§11's authentication leaves` section
//! below opens with the omissions its five shims leave — a `Display` impl no
//! shim in this file covers, and the instantiations of a generic entry point
//! that a shim driving ONE iterator type does not reach. original issue 69 is the
//! issue filed when a 3312-line file went unshimmed and nothing said so; a gap
//! that reads as coverage is the defect, and a gap with its reason beside it is
//! not.
//!
//! # Why the proof lives here rather than in `h1-proto`'s copy
//!
//! NOT because a shim cannot reach across a crate boundary. It can, and it did.
//! While these three shims still sat in `h1-proto/tests/no_panic.rs` — after
//! `grammar` and `media` had already moved into this crate — a reachable `v[0]`
//! injected into `media::parse_qvalue` failed that crate's release + fat-LTO
//! link with `no-panic` naming `shim_parse_qvalue` AND `shim_weight_for`, and
//! the same injection into `grammar::is_token`, the §5.6.6 walk's default
//! member-name rule, named `shim_parameterised_list` and `shim_weight_for`.
//! Both measured on this branch, immediately before the move; either one on its
//! own refutes the claim that a cross-crate shim proves nothing. Fat LTO is
//! what makes such a shim provable and it was doing so, so the reasons to move
//! are the three below and not that one.
//!
//! **The proof travels with the code it proves.** An edit to `grammar` or
//! `media` and the shim covering it now land in one crate and one review. Split
//! across two, the shim is a file that a change to this crate does not open,
//! and the link failure it raises arrives out of a crate the author was not
//! editing — which is also how the `fn`-pointer hazard below took a while to
//! read.
//!
//! **`media::parse_qvalue` goes back to `pub(crate)`.** A crate boundary admits
//! no visibility narrower than `pub`, so serving `h1-proto`'s test meant
//! publishing a bare `qvalue` reader in this crate's API permanently, for no
//! caller — the derivation callers want is `weight_for`. The shim reaches it
//! through the feature-gated, doc-hidden `__no_panic_internals` forwarder
//! instead, and the function is crate-private again.
//!
//! **This crate's own `panic-free` claim gets a proof of its own.** Its
//! `Cargo.toml` description and its README both say `panic-free`; every sibling
//! that says so — `websocket-proto`, `h1-proto`, `h3-proto` — carries its
//! own `tests/no_panic.rs`, and until this file existed `http-semantics` was
//! the one making the claim with no link proof of its own. It was not
//! unproven: `h1-proto`'s step did red on a regression in this crate's
//! code, which is the measurement above. It was proved CONTINGENTLY — the
//! coverage belonged to another crate's test file and lasted exactly as long as
//! that file chose to carry these three shims. Deleting them there would have
//! been a green diff in a crate that owes this one nothing, and this crate's
//! own gates would have said the same thing before and after. A proof that can
//! be dropped by an edit its subject cannot see is the failure mode the
//! lie-control below exists for, one level up.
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
//! link. EVERY argument at EVERY call site below is wrapped.
//!
//! [`the_link_proof_is_not_vacuous`] is the permanent check that this still
//! holds: under the internal `test-no-panic-lie` feature the file grows one
//! shim with a deliberately reachable panic, fed through `black_box` exactly as
//! the real ones are, and BUILDING IT MUST FAIL. CI asserts that failure (see
//! the `no-panic` job), so a future change that disarms the guard — a dropped
//! `black_box`, a profile without LTO, a `no-panic` release that stops
//! emitting the symbol — turns that step green and reds the build.
//!
//! # A walk takes its rule as a type, never as a `fn` pointer
//!
//! The other way a shim here stops being provable, and unlike the one above it
//! fails LOUDLY — on a shim you did not touch.
//!
//! A generic walk that takes its behaviour as a `fn(&[u8]) -> bool` POINTER
//! rather than as a type parameter monomorphizes ONCE per iterator type, no
//! matter how many different predicates are passed to it. Two `#[no_panic]`
//! shims reaching that single instantiation with two different predicate
//! VALUES leave the pointer un-constant-foldable — LLVM cannot devirtualize it,
//! the indirect call survives, and the unwind edge it carries empties BOTH
//! proofs at once. The link reds naming both shims, and the one you just
//! edited is not necessarily the cause: the fault belongs to the PAIR.
//!
//! `grammar::parameterised_list` and the
//! `parameterised_list_with(…, is_media_name)` behind `media::accept` were that
//! case while the walker carried its member-name rule as a pointer. Measured:
//! giving [`shim_weight_for`] a field's LINES to walk through `Copied` red the
//! fat-LTO link naming [`shim_parameterised_list`] beside it, removing either
//! shim made the build link clean again, and a shim reaching the walk directly
//! through `accept` did the same (slatetrade/fulmar#13). The rule is a type parameter
//! now, so each rule is an instantiation of its own that calls its rule
//! directly, whatever adapter drives it. [`shim_accept`] is that last shape —
//! `accept` over `Copied`, the adapter [`shim_parameterised_list`] uses — and
//! the step that links this file fails if the two still share a walk.
//!
//! The `negotiation` walk never carried the hazard: its element rule is an enum
//! matched inside. Its shims still drive it through an adapter each — `Copied`,
//! `Map` and `Cloned` — as a precaution rather than a requirement: should
//! either walk take its rule as a pointer again, no two of them share an
//! instantiation to empty together.
//!
//! # Running it
//!
//! Run it the way CI does. Two settings are part of the invocation rather than
//! optimizations:
//!
//! * **release** — `no-panic` only proves anything once the optimizer has
//!   pruned provably-dead panic branches. In debug the link guard is disabled
//!   (see the macro below) and would otherwise false-positive.
//! * **fat LTO** — the shims live in this test binary and the code under test
//!   lives in `http-semantics`, whose leaves are not `#[inline]`. Without
//!   whole-program optimization the linker sees an opaque cross-crate call that
//!   might unwind, and EVERY shim false-positives regardless of its body. LTO
//!   is what gives `no-panic` the whole body to reason about; it is set on the
//!   command line so the crate's own release profile stays untouched.
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p http-semantics --release --features test-no-panic --test no_panic
//!
//! # …and the lie-check, which MUST fail to build:
//! ! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p http-semantics --release --features test-no-panic-lie --test no_panic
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

use core::{hint::black_box, num::NonZeroU32};

use http_semantics::{
  __no_panic_internals::{
    ValueTail, adler32_digest, auth_param, check_decompress_limits, crc32_digest,
    gzip_header_parse, gzip_trailer_parse, is_valid_zlib_header, parse_qvalue, token68_end,
    zlib_trailer_parse,
  },
  alt_svc::{AltSvc, alt_svc},
  auth::{auth_info, challenges, credentials},
  coding::{
    DecompressLimits, PartialContentPolicy, ResponseAction, ResponseCodingPlan,
    parse_content_encoding,
  },
  date::{
    DateError, HttpDate, IMF_FIXDATE_LEN, format_imf_fixdate, parse_http_date, parse_http_date_from,
  },
  forwarding::{
    MaxForwards, MaxForwardsError, MaxForwardsValue, MessageSide, is_connection_specific,
    parse_max_forwards, via,
  },
  grammar::{
    CommentError, MAX_COMMENT_DEPTH, ParamSyntax, ParamValue, comment_end, is_valid_authority,
    is_valid_path_and_query, is_valid_query, parameterised_list, validate_field_value,
  },
  media::{accept, media_type, mime_content_type, weight_for},
  method::{is_idempotent, is_safe},
  multipart::{Event, Framer, MultipartError},
  negotiation::{
    Acceptability, Direction, VaryMember, accept_charset, accept_encoding, accept_language,
    encoding_acceptability, vary,
  },
  priority::{MAX_ENCODED_LEN, MAX_OVERRIDE_ENCODED_LEN, Priority, PriorityOverride},
  range::{AcceptRanges, ContentRange, RangesSpecifier, Resolved, multipart::ByteRangesReader},
  redirect::{NextMethod, keeps_field, method_after},
  retry_after::{RetryAfter, RetryAfterError, parse_retry_after_from},
  te::{SenderTe, TeError},
  validator::{EntityTag, TagList},
};

// ── parameterised-list walk ───────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `grammar::parameterised_list` — the join-aware list walk, driven
  /// through BOTH its levels, since the member iterator hands its work to a
  /// `ParamIter` the caller drives separately.
  ///
  /// `syntax` is an ARGUMENT rather than a constant, and `black_box`ed at every
  /// call site like every other one here, for a reason particular to it: it
  /// selects between RFC 9110 §5.6.6's `parameter` and §10.1.4's
  /// `transfer-parameter` at four `match` sites inside the walk, and a shim that
  /// handed it a constant would let LLVM fold the other arm away and prove
  /// nothing about it. Opaque, both arms are compiled and both are covered by
  /// the one symbol.
  ///
  /// Returns the bytes it read, so nothing here can be optimized out as
  /// unused: a call whose result is dead takes the shim's body with it and
  /// proves nothing.
  fn shim_parameterised_list(lines: &[&[u8]], syntax: ParamSyntax) -> usize {
    let mut seen = 0usize;
    for member in parameterised_list(lines.iter().copied(), syntax) {
      let Ok(member) = member else { break };
      seen = seen.wrapping_add(member.name().len());
      for param in member.params() {
        let Ok((name, value)) = param else { break };
        seen = seen.wrapping_add(name.len());
        seen = seen.wrapping_add(match value {
          ParamValue::Token(bytes) | ParamValue::Quoted(bytes) => bytes.len(),
          // `#[non_exhaustive]`: `None` carries no bytes, and neither does a
          // variant this file has not been taught yet.
          _ => 0,
        });
      }
    }
    seen
  }
}

#[test]
fn parameterised_list_is_panic_free() {
  // One line, with a quoted comma and a quoted semicolon that are data.
  assert!(
    shim_parameterised_list(
      black_box(&[
        b"permessage-deflate; client_max_window_bits=10, x-private; note=\"a,b;c\"".as_slice(),
      ]),
      black_box(ParamSyntax::Parameter)
    ) > 0
  );
  // A value that spans the §5.2 join, and the member behind it.
  assert!(
    shim_parameterised_list(
      black_box(&[b"ext; q=\"a".as_slice(), b"b\", other"]),
      black_box(ParamSyntax::Parameter)
    ) > 0
  );
  // The same string left open when the LAST line ends.
  assert!(
    shim_parameterised_list(
      black_box(&[b"ext; q=\"a".as_slice(), b"b"]),
      black_box(ParamSyntax::Parameter)
    ) > 0
  );
  // Empty elements, empty lines, and OWS-only lines.
  assert!(
    shim_parameterised_list(
      black_box(&[b", ext ,, other,".as_slice(), b"", b" ", b"last"]),
      black_box(ParamSyntax::Parameter)
    ) > 0
  );
  // The other production, over the `BWS` only it admits — the arm a shim
  // driven with a constant would have folded away, and the RFC 9110 §10.1.4
  // value whose boundary the §5.6.6 reading once cut inside a quoted-string.
  assert!(
    shim_parameterised_list(
      black_box(&[b"gzip;p = \"a,b\", chunked".as_slice()]),
      black_box(ParamSyntax::TransferParameter)
    ) > 0
  );
  assert!(
    shim_parameterised_list(
      black_box(&[b"gzip;p\t=\t\"a".as_slice(), b"b\" ; q = c, chunked"]),
      black_box(ParamSyntax::TransferParameter)
    ) > 0
  );
  // The slot RFC 9110 §10.1.4 does not bracket, empty in each of the three
  // places — the arm that reports a missing `transfer-parameter` and stops.
  for field in [b"gzip;".as_slice(), b"gzip;;p=x", b"gzip;p=x;", b"gzip; ;"] {
    assert!(
      shim_parameterised_list(
        black_box(&[field]),
        black_box(ParamSyntax::TransferParameter)
      ) > 0
    );
  }
  // The parameters RFC 9110 §5.2's join leaves on a LATER field line, which are
  // walked where they are cut rather than out of the member's own slice: an
  // empty slot behind the join, a value that closed across a SECOND join and
  // ran on past the close, and a string a later parameter left open when the
  // lines ran out. Driven under both productions, since the walk that reads
  // them takes the member's own.
  for syntax in [ParamSyntax::Parameter, ParamSyntax::TransferParameter] {
    assert!(
      shim_parameterised_list(
        black_box(&[b"gzip;p=\"a".as_slice(), b"\";;q=x, chunked"]),
        black_box(syntax)
      ) > 0
    );
    assert!(
      shim_parameterised_list(
        black_box(&[
          b"gzip;p=\"a".as_slice(),
          b"\";q=\"b",
          b"\"junk;r=x, chunked"
        ]),
        black_box(syntax)
      ) > 0
    );
    assert!(
      shim_parameterised_list(
        black_box(&[b"gzip;p=\"a".as_slice(), b"\";q=\"b"]),
        black_box(syntax)
      ) > 0
    );
    assert!(
      shim_parameterised_list(
        black_box(&[b"gzip;p=\"a".as_slice(), b"\";q = \"b\"junk, chunked"]),
        black_box(syntax)
      ) > 0
    );
    // A repetition refused with a quoted-string written behind it, which is the
    // arm that recovers the member's extent by a raw comma and then gets past
    // what is left of the member — one where that string never closes, one where
    // it closes and holds a comma, and one where what is left of the member is
    // no `token` and is crossed rather than read.
    assert!(
      shim_parameterised_list(
        black_box(&[b"gzip;p=\"a".as_slice(), b"\";;q=\"oops, chunked"]),
        black_box(syntax)
      ) > 0
    );
    assert!(
      shim_parameterised_list(
        black_box(&[b"gzip;@=1;q=\"a,b\", x\"y, chunked".as_slice()]),
        black_box(syntax)
      ) > 0
    );
    // A parameter with no value, in front of RFC 9110 §5.2's join and behind
    // it: the arm `ValuelessParameter` picks between.
    assert!(
      shim_parameterised_list(
        black_box(&[b"gzip;q, chunked".as_slice()]),
        black_box(syntax)
      ) > 0
    );
    assert!(
      shim_parameterised_list(
        black_box(&[b"gzip;p=\"a".as_slice(), b"\";q, chunked"]),
        black_box(syntax)
      ) > 0
    );
  }
  // A name that is not a token, a forbidden byte inside a quoted-string, no
  // lines at all, an empty line, and garbage: Err or nothing, never a panic.
  assert_eq!(
    shim_parameterised_list(
      black_box(&[b"ext@1".as_slice()]),
      black_box(ParamSyntax::Parameter)
    ),
    0
  );
  assert_eq!(
    shim_parameterised_list(
      black_box(&[b"ext; q=\"a\x00b\"".as_slice()]),
      black_box(ParamSyntax::Parameter)
    ),
    0
  );
  assert_eq!(
    shim_parameterised_list(black_box(&[]), black_box(ParamSyntax::TransferParameter)),
    0
  );
  assert_eq!(
    shim_parameterised_list(
      black_box(&[b"".as_slice()]),
      black_box(ParamSyntax::Parameter)
    ),
    0
  );
  assert_eq!(
    shim_parameterised_list(
      black_box(&[[0xff, 0xfe, 0x00].as_slice()]),
      black_box(ParamSyntax::TransferParameter)
    ),
    0
  );
}

// ── qvalue reader ─────────────────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `media::parse_qvalue` — the `qvalue` reader whose digit
  /// accumulation is the media feature's only CHECKED accumulation.
  fn shim_parse_qvalue(v: &[u8]) -> u16 {
    match parse_qvalue(v) {
      Some(w) => w.thousandths(),
      None => 0,
    }
  }
}

#[test]
fn parse_qvalue_is_panic_free() {
  // The accumulation itself: three places, each scaled by its position, and
  // the largest and smallest sums the grammar admits.
  assert_eq!(shim_parse_qvalue(black_box(b"0.999".as_slice())), 999);
  assert_eq!(shim_parse_qvalue(black_box(b"0.001".as_slice())), 1);
  assert_eq!(shim_parse_qvalue(black_box(b"1.000".as_slice())), 1000);
  // `[ "." 0*3DIGIT ]` admits zero digits after the dot, and the bare forms
  // never enter the loop at all.
  assert_eq!(shim_parse_qvalue(black_box(b"0.".as_slice())), 0);
  assert_eq!(shim_parse_qvalue(black_box(b"1.".as_slice())), 1000);
  assert_eq!(shim_parse_qvalue(black_box(b"1".as_slice())), 1000);
  // Refusals, each reaching a different exit: a fourth digit, a byte ABOVE
  // `9`, a byte BELOW `0` (the checked subtraction's own edge), a first byte
  // that is neither `0` nor `1`, empty input, and a non-ASCII digit position.
  assert_eq!(shim_parse_qvalue(black_box(b"0.5000".as_slice())), 0);
  assert_eq!(shim_parse_qvalue(black_box(b"0.abc".as_slice())), 0);
  assert_eq!(shim_parse_qvalue(black_box(b"0.!!".as_slice())), 0);
  assert_eq!(shim_parse_qvalue(black_box(b"2".as_slice())), 0);
  assert_eq!(shim_parse_qvalue(black_box(b"".as_slice())), 0);
  assert_eq!(
    shim_parse_qvalue(black_box([0x30u8, 0x2e, 0xff].as_slice())),
    0
  );
}

// ── Accept weight selection ───────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `media::weight_for` — the §12.5.1 selection, driven over the
  /// whole walk: the range iterator, each range's parameter walk, and the
  /// candidate's, plus the per-instance match between them.
  ///
  /// Takes the field's LINES rather than one value, for the same reason
  /// `shim_parameterised_list` does: fixing the count at one monomorphizes
  /// `accept` over `[&[u8]; 1]` and leaves RFC 9110 §5.2's join branches —
  /// `ValueSpansFieldLines`, the after-join quoted scan — visibly dead, so the
  /// optimizer prunes the very code the proof is meant to cover.
  ///
  /// Returns the weight so nothing here is optimized out as unused.
  ///
  /// `copied()`, the adapter `shim_parameterised_list` drives the walker with:
  /// once a pairing that failed the fat-LTO link naming both shims, while the
  /// walker carried its member-name rule as a `fn` pointer. The module doc's
  /// section on `fn` pointers says why it cannot now.
  fn shim_weight_for(candidate: &[u8], lines: &[&[u8]]) -> u16 {
    match media_type(candidate) {
      Ok(m) => match weight_for(&m, lines.iter().copied()) {
        Ok(w) => w.thousandths(),
        Err(_) => 0,
      },
      Err(_) => 0,
    }
  }
}

#[test]
fn weight_for_is_panic_free() {
  // §12.5.1's precedence over a field carrying both shapes, and over the §5.2
  // join: one repeated field is one comma-joined value, so the two ranges here
  // straddle a member boundary the walk has to reconstruct.
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[b"text/html;q=0.5".as_slice(), b"*/*;q=0.1"])
    ),
    500
  );
  // The same field with an empty line between: §5.6.1.2 has the walk skip the
  // empty element the join produces.
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[b"text/html;q=0.5".as_slice(), b"", b"*/*;q=0.1"])
    ),
    500
  );
  // A quoted value OPENED on one line and CLOSED on the next: well formed, not
  // one contiguous slice, and the branch a single-line fixture cannot reach.
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[b"text/html;boundary=\"a".as_slice(), b"b\";q=0.5"])
    ),
    0
  );
  // The same string left OPEN when the last line ends.
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[b"text/html;boundary=\"a".as_slice(), b"b"])
    ),
    0
  );
  // No lines at all is §12.4.1's ABSENCE, which short-circuits before the walk
  // and answers §12.4.2's default weight; one empty line is a field that WAS
  // sent, naming an empty list, which walks and matches nothing. Two inputs,
  // two answers, and the early return is a branch of its own to prove clean.
  assert_eq!(
    shim_weight_for(black_box(b"text/html".as_slice()), black_box(&[])),
    1000
  );
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[b"".as_slice()])
    ),
    0
  );
  // Each wildcard shape reached on its own.
  assert_eq!(
    shim_weight_for(
      black_box(b"application/json".as_slice()),
      black_box(&[b"*/*;q=0.25".as_slice()])
    ),
    250
  );
  assert_eq!(
    shim_weight_for(
      black_box(b"text/plain".as_slice()),
      black_box(&[b"text/*;q=0.75".as_slice()])
    ),
    750
  );
  // Nothing matched: §12.4.3's unacceptable, which is `Weight::ZERO`.
  assert_eq!(
    shim_weight_for(
      black_box(b"image/png".as_slice()),
      black_box(&[b"text/html".as_slice()])
    ),
    0
  );
  // The per-instance parameter match, over a quoted range value and over a
  // `quoted-pair` inside one — both reach `unescape_into`'s two passes and the
  // unescaped comparison.
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html;charset=utf-8".as_slice()),
      black_box(&[b"text/html;charset=\"utf-8\";q=0.8".as_slice()])
    ),
    800
  );
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html;charset=utf-8".as_slice()),
      black_box(&[b"text/html;charset=\"ut\\f-8\";q=0.8".as_slice()])
    ),
    800
  );
  // A doubled parameter on both sides: the `taken` record has to spend two
  // distinct slots rather than the same one twice.
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html;a=1;a=2".as_slice()),
      black_box(&[b"text/html;a=1;a=2;q=0.9".as_slice()])
    ),
    900
  );
  // The weight's own eight-byte unescape buffer: a quoted `qvalue` that fits,
  // and one longer than the buffer, which is `BufferTooSmall` lifted to
  // `BadWeight` rather than a write past the end.
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[b"text/html;q=\"0.6\"".as_slice()])
    ),
    600
  );
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[b"text/html;q=\"000000000000\"".as_slice()])
    ),
    0
  );
  // Past `MAX_TRACKED_PARAMS` candidate instances, with a range parameter that
  // matches none of them, so the walk runs off the end of the record: refused,
  // never answered wrongly.
  assert_eq!(
    shim_weight_for(
      black_box(
        b"text/html;a=1;b=2;c=3;d=4;e=5;f=6;g=7;h=8;i=9;j=10;k=11;l=12;m=13;n=14;o=15;p=16;r=17"
          .as_slice()
      ),
      black_box(&[b"text/html;zz=1;q=0.4".as_slice()])
    ),
    0
  );
  // Faults on either side: a valueless range parameter, an unterminated
  // quoted-string, and a candidate that is a list.
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[b"text/html;q".as_slice()])
    ),
    0
  );
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[b"text/html;charset=\"ab".as_slice()])
    ),
    0
  );
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html, text/plain".as_slice()),
      black_box(&[b"*/*".as_slice()])
    ),
    0
  );
  // Empty input on both sides, then garbage on each side in turn, so neither
  // half can hide behind the other's refusal.
  assert_eq!(
    shim_weight_for(black_box(b"".as_slice()), black_box(&[b"".as_slice()])),
    0
  );
  assert_eq!(
    shim_weight_for(
      black_box([0xffu8, 0xfe, 0x00].as_slice()),
      black_box(&[b"*/*".as_slice()])
    ),
    0
  );
  assert_eq!(
    shim_weight_for(
      black_box(b"text/html".as_slice()),
      black_box(&[[0x2cu8, 0xff, 0x3b, 0x00].as_slice(), [0xfe].as_slice()])
    ),
    0
  );
}

no_panic_shim! {
  /// Shim over `media::accept` — the §12.5.1 range walk on its own, over a
  /// field's LINES and through `Copied`, the adapter `shim_parameterised_list`
  /// drives the same walker with.
  ///
  /// That pairing is the shape slatetrade/fulmar#13 measured failing the fat-LTO
  /// link, naming both shims, while the walker's member-name rule was a `fn`
  /// pointer: `is_token` behind `parameterised_list` and `is_media_name` behind
  /// this entry point shared one instantiation per iterator type. Each rule is
  /// an instantiation of its own now, and this shim is what holds that at the
  /// link — the module doc's section on `fn` pointers has the mechanism.
  ///
  /// Returns what it read, so a call whose result is dead cannot take the
  /// shim's body with it.
  fn shim_accept(lines: &[&[u8]]) -> usize {
    let mut seen = 0usize;
    for range in accept(lines.iter().copied()) {
      let Ok(range) = range else { break };
      seen = seen.wrapping_add(range.ty().map_or(0, str::len));
      seen = seen.wrapping_add(range.subtype().map_or(0, str::len));
      seen = seen.wrapping_add(usize::from(range.weight().thousandths()));
    }
    seen
  }
}

#[test]
fn accept_is_panic_free() {
  // One range, and the default weight §12.4.2 gives it.
  assert_eq!(shim_accept(black_box(&[b"text/html".as_slice()])), 1008);
  // Over the §5.2 join, and each wildcard shape: `*/*` names neither half and
  // `type/*` names its type alone.
  assert_eq!(
    shim_accept(black_box(&[b"text/html;q=0.5".as_slice(), b"*/*;q=0.1"])),
    608
  );
  assert_eq!(shim_accept(black_box(&[b"text/*;q=0.75".as_slice()])), 754);
  // A quoted value opened on one line and closed on the next, which latches
  // the walk with that parameter's fault before any range is handed over.
  assert_eq!(
    shim_accept(black_box(&[
      b"text/html;boundary=\"a".as_slice(),
      b"b\";q=0.5"
    ])),
    0
  );
  // A name that is not `type "/" subtype`, a weight that is not a `qvalue`,
  // bytes no `token` holds, and no field line at all.
  assert_eq!(shim_accept(black_box(&[b"text".as_slice()])), 0);
  assert_eq!(shim_accept(black_box(&[b"text/html;q=1.5".as_slice()])), 0);
  assert_eq!(
    shim_accept(black_box(&[[0xffu8, 0x2f, 0x61].as_slice()])),
    0
  );
  assert_eq!(shim_accept(black_box(&[])), 0);
}

// ── HTTP-date, both halves ────────────────────────────────────────────────────

/// 2026-01-01T00:00:00Z, this crate's own anchor — the reference instant a
/// caller with a clock in the year this was written would pass.
const NOW_2026: i64 = 1_767_225_600;

/// 0000-01-01T00:00:00Z, the earliest instant `year = 4DIGIT` can spell. The
/// fifty-year rule refuses most two-digit years measured from here, which is
/// the arm that would otherwise not be compiled.
const NOW_YEAR_ZERO: i64 = -62_167_219_200;

/// 9990-11-06T08:49:37Z, a clock late enough that the rule answers a year past
/// `year = 4DIGIT` — the input `format_imf_fixdate_is_panic_free` needs to
/// reach the writer's own ceiling.
const NOW_YEAR_9990: i64 = 253_113_497_377;

no_panic_shim! {
  /// Shim over `date::parse_http_date` and `date::parse_http_date_from` — the
  /// RFC 9110 §5.6.7 reader, which picks one of three formats from the input's
  /// own fourth byte and then walks that format's fixed columns.
  ///
  /// Both entry points, because the wrapper is not the general one: the fifty-
  /// year window is arithmetic over a reference INSTANT, and driving only
  /// `parse_http_date` hands it the crate's own CONSTANT anchor, which LLVM
  /// folds — leaving `fifty_year_window` proved over one input rather than
  /// compiled for real. `now_unix_seconds` arrives opaque, so it is not.
  ///
  /// That argument is an `i64` of seconds and every one of them is legal, so
  /// the two calendar conversions behind the window — `civil_from_days` on the
  /// way in and `days_from_civil` on the way back out — are compiled here over
  /// the whole of `i64` rather than over a plausible clock reading. The call
  /// sites drive both ends of it.
  ///
  /// `unix_seconds` is called on the way out rather than for the answer: it is
  /// where the epoch conversion and its four `div_euclid`s live, and nothing
  /// else in this file reaches them.
  ///
  /// Returns what it read, so nothing here is optimized out as unused.
  fn shim_parse_http_date(v: &[u8], now_unix_seconds: i64) -> i64 {
    let anchored = match parse_http_date(v) {
      Ok(date) => date.unix_seconds(),
      Err(_) => 0,
    };
    let measured = match parse_http_date_from(v, now_unix_seconds) {
      Ok(date) => i64::from(date.year()),
      Err(_) => 0,
    };
    anchored.wrapping_add(measured)
  }
}

#[test]
fn parse_http_date_is_panic_free() {
  // §5.6.7's own worked example, one instant in all three formats, so each of
  // the three column walks is compiled over input the optimizer cannot see.
  for input in [
    b"Sun, 06 Nov 1994 08:49:37 GMT".as_slice(),
    b"Sunday, 06-Nov-94 08:49:37 GMT",
    b"Sun Nov  6 08:49:37 1994",
  ] {
    assert!(shim_parse_http_date(black_box(input), black_box(NOW_2026)) > 0);
  }
  // The epoch conversion on both sides of its own origin, and at the far end of
  // `year = 4DIGIT`, where the era arithmetic floors rather than truncates.
  assert_eq!(
    shim_parse_http_date(
      black_box(b"Thu, 01 Jan 1970 00:00:00 GMT".as_slice()),
      black_box(NOW_2026)
    ),
    1970
  );
  assert!(
    shim_parse_http_date(
      black_box(b"Sat, 01 Jan 0000 00:00:00 GMT".as_slice()),
      black_box(NOW_2026)
    ) < 0
  );
  // The two-digit window, driven across the whole domain of the argument, since
  // every `i64` of seconds is an instant. `i64::MIN` and `i64::MAX` put
  // `civil_from_days` at the far ends of what it can be asked, and with
  // `NOW_YEAR_ZERO` they are the three at which §5.6.7's rule names a year
  // outside `u16` and the parse REFUSES — so the refusing arm is compiled here
  // rather than pruned. The other three answer: `94` reads as 1994 from the
  // epoch and from 2026, and as 9994 from `NOW_YEAR_9990`. The anchored half of
  // the answer is what keeps the sum non-zero across all six.
  for reference in [
    i64::MIN,
    NOW_YEAR_ZERO,
    0,
    NOW_2026,
    NOW_YEAR_9990,
    i64::MAX,
  ] {
    assert!(
      shim_parse_http_date(
        black_box(b"Sunday, 06-Nov-94 08:49:37 GMT".as_slice()),
        black_box(reference)
      ) != 0
    );
  }
  // A refusal reaching each of the rules: no fourth byte at all, a length no
  // format has, a name, a month, a separator, a zone, a field out of range, and
  // bytes that are not ASCII at every column the walks read.
  for refused in [
    b"".as_slice(),
    b"Sun",
    b"Sun, 06 Nov 1994",
    b"Xxx, 06 Nov 1994 08:49:37 GMT",
    b"Sun, 06 Xxx 1994 08:49:37 GMT",
    b"Sun, 06 Nov 1994 08.49:37 GMT",
    b"Sun, 06 Nov 1994 08:49:37 UTC",
    b"Wed, 31 Nov 1994 08:49:37 GMT",
    b"Sun, 06 Nov 19x4 08:49:37 GMT",
    &[0xffu8; 29],
    &[0xffu8; 30],
    &[0xffu8; 24],
    &[0x2cu8; 29],
  ] {
    assert_eq!(
      shim_parse_http_date(black_box(refused), black_box(NOW_2026)),
      0
    );
  }
}

no_panic_shim! {
  /// Shim over `date::format_imf_fixdate` — §5.6.7's writing half, whose one
  /// bounds check stands between a caller's buffer and twenty-nine bytes.
  ///
  /// The `HttpDate` arrives as an opaque REFERENCE and the buffer as an opaque
  /// slice, so neither the fields the writer spells nor the length it checks
  /// them against is a constant here. Parsing is deliberately left OUT of this
  /// shim: sharing a body with `shim_parse_http_date` would let a panic edge in
  /// the reader red this one too, and a shim should fail for the code it names.
  ///
  /// Returns the byte count so nothing here is optimized out as unused.
  fn shim_format_imf_fixdate(date: &HttpDate, out: &mut [u8]) -> usize {
    format_imf_fixdate(date, out).unwrap_or_default()
  }
}

#[test]
fn format_imf_fixdate_is_panic_free() {
  let mut out = [0u8; IMF_FIXDATE_LEN];
  // Every shape the writer has a branch for: the derived day name across the
  // epoch in both directions, the leap second `time-of-day` admits, and each
  // end of the year range it will spell — 1900, RFC 5322 §3.3's floor, and
  // 9999, `year = 4DIGIT`'s ceiling.
  for input in [
    b"Sun, 06 Nov 1994 08:49:37 GMT".as_slice(),
    b"Sun Nov  6 08:49:37 1994",
    b"Thu, 01 Jan 1970 00:00:00 GMT",
    b"Wed, 31 Dec 1969 23:59:59 GMT",
    b"Sun, 01 Jan 1900 00:00:00 GMT",
    b"Sun, 31 Dec 1995 23:59:60 GMT",
    b"Sun, 06 Nov 9999 08:49:37 GMT",
  ] {
    let date = parse_http_date(input).expect("a date this file supplies");
    assert_eq!(
      shim_format_imf_fixdate(black_box(&date), black_box(&mut out[..])),
      IMF_FIXDATE_LEN
    );
  }
  // The size check itself, over every length up to the exact one. `len` is
  // opaque, so the branch is compiled rather than folded — which is the whole
  // point of the shim: replace this check with an index and the link reds.
  let date = parse_http_date(b"Sun, 06 Nov 1994 08:49:37 GMT").expect("§5.6.7's own example");
  for len in 0..IMF_FIXDATE_LEN {
    let mut short = [0u8; IMF_FIXDATE_LEN];
    assert_eq!(
      shim_format_imf_fixdate(black_box(&date), black_box(&mut short[..len])),
      0
    );
  }
  // The two years the writer refuses with room to spare in the buffer, which
  // are its other two exits: one past `year = 4DIGIT`'s ceiling, and one below
  // RFC 5322 §3.3's floor. Both are dates this crate's own reader produced.
  let past_four_digits =
    parse_http_date_from(b"Sunday, 06-Nov-40 08:49:37 GMT", black_box(NOW_YEAR_9990))
      .expect("a five-digit year");
  assert_eq!(
    shim_format_imf_fixdate(black_box(&past_four_digits), black_box(&mut out[..])),
    0
  );
  let before_1900 =
    parse_http_date(b"Sat, 01 Jan 0000 00:00:00 GMT").expect("`year = 4DIGIT` spells 0000");
  assert_eq!(
    shim_format_imf_fixdate(black_box(&before_1900), black_box(&mut out[..])),
    0
  );
}

no_panic_shim! {
  /// Shim over `HttpDate::from_unix_seconds` — the way into an `HttpDate`
  /// from a clock: a range check, a floor split into days and seconds of the
  /// day, `civil_from_days`, and the one constructor that range-checks.
  ///
  /// A leaf, and its one argument arrives opaque. Every `i64` is a clock
  /// reading a caller can pass, so the range check is compiled over all of
  /// them rather than folded for one, and the call sites drive both of its
  /// ends, one second past each, and both ends of `i64`. Parsing and writing
  /// are left out, for the reason `shim_format_imf_fixdate` gives.
  ///
  /// Answers the year it built, or `u16::MAX` for a refusal: no date it builds
  /// has that year, so the two answers cannot be confused, and nothing here is
  /// optimized out as unused.
  fn shim_from_unix_seconds(unix_seconds: i64) -> u16 {
    match HttpDate::from_unix_seconds(unix_seconds) {
      Ok(date) => date.year(),
      Err(_) => u16::MAX,
    }
  }
}

#[test]
fn from_unix_seconds_is_panic_free() {
  // Inside the range: both of its ends, the second either side of the epoch,
  // and a leap day, so the split floors on both sides of zero and the calendar
  // runs at both ends of what it is asked here.
  for (unix_seconds, year) in [
    (-62_167_219_200, 0),
    (-1, 1969),
    (0, 1970),
    (951_782_400, 2000),
    (253_402_300_799, 9999),
  ] {
    assert_eq!(shim_from_unix_seconds(black_box(unix_seconds)), year);
  }
  // Outside it: one second past each end, and both ends of `i64`, which the
  // range check refuses before the split divides them.
  for unix_seconds in [i64::MIN, -62_167_219_201, 253_402_300_800, i64::MAX] {
    assert_eq!(shim_from_unix_seconds(black_box(unix_seconds)), u16::MAX);
  }
}

// ── Retry-After, read and counted ─────────────────────────────────────────────

/// 1999-12-31T23:59:59Z, the instant RFC 9110 §10.2.3's own date example names.
const LAST_SECOND_OF_1999: i64 = 946_684_799;

no_panic_shim! {
  /// Shim over `retry_after::parse_retry_after_from` — RFC 9110 §10.2.3's
  /// reader: the empty check, the split on all digits, the checked `1*DIGIT`
  /// fold into a `u64`, and §5.6.7's reader behind them for a value that is
  /// not all digits.
  ///
  /// `now_unix_seconds` arrives opaque, as it does for `shim_parse_http_date`,
  /// so the fifty-year window behind the date form is compiled over every
  /// `i64` rather than folded for one. `parse_retry_after` is the same split
  /// with `parse_http_date` as its date reader, whose anchor is a constant
  /// LLVM folds, so it has no shim of its own: the split's body is the one
  /// compiled here, and that reader is `shim_parse_http_date`'s subject.
  ///
  /// Answers the whole result, so nothing here is optimized out as unused, and
  /// every call site asserts the exact answer rather than a digest of it.
  fn shim_parse_retry_after_from(
    value: &[u8],
    now_unix_seconds: i64,
  ) -> Result<RetryAfter, RetryAfterError> {
    parse_retry_after_from(value, now_unix_seconds)
  }
}

#[test]
fn parse_retry_after_from_is_panic_free() {
  let last_second_of_1999 =
    RetryAfter::At(HttpDate::from_unix_seconds(LAST_SECOND_OF_1999).expect("1999-12-31T23:59:59Z"));
  // Each form, and each refusal with its reason: a delay at both ends of a
  // `u64` and behind leading zeros, past its end, an empty value, values that
  // are not all digits and are no date either, and §10.2.3's own date in all
  // three of §5.6.7's formats.
  for (value, want) in [
    (b"120".as_slice(), Ok(RetryAfter::Delay(120))),
    (b"0", Ok(RetryAfter::Delay(0))),
    (b"18446744073709551615", Ok(RetryAfter::Delay(u64::MAX))),
    (b"000000000000000000000120", Ok(RetryAfter::Delay(120))),
    (&[b'0'; 64], Ok(RetryAfter::Delay(0))),
    (b"18446744073709551616", Err(RetryAfterError::DelayOverflow)),
    (&[b'9'; 64], Err(RetryAfterError::DelayOverflow)),
    (b"", Err(RetryAfterError::Empty)),
    (b"-5", Err(RetryAfterError::Date(DateError::Length))),
    (b" 12", Err(RetryAfterError::Date(DateError::Length))),
    (b"+120", Err(RetryAfterError::Date(DateError::DayName))),
    (b"Fri, 31 Dec 1999 23:59:59 GMT", Ok(last_second_of_1999)),
    (b"Fri Dec 31 23:59:59 1999", Ok(last_second_of_1999)),
    (b"Friday, 31-Dec-99 23:59:59 GMT", Ok(last_second_of_1999)),
  ] {
    assert_eq!(
      shim_parse_retry_after_from(black_box(value), black_box(NOW_2026)),
      want,
      "{value:?}"
    );
  }
  // The clock, across its whole domain as `shim_parse_http_date` drives it.
  // From 2060-01-01 a `99` is 2099, and from either end of `i64` §5.6.7's rule
  // names a year no `u16` holds, so the window's refusal is compiled here
  // rather than pruned. A delay reads the same against all three.
  let last_second_of_2099 =
    RetryAfter::At(HttpDate::from_unix_seconds(4_102_444_799).expect("2099-12-31T23:59:59Z"));
  for (now, want) in [
    (2_840_140_800, Ok(last_second_of_2099)),
    (
      i64::MIN,
      Err(RetryAfterError::Date(DateError::FiftyYearWindow)),
    ),
    (
      i64::MAX,
      Err(RetryAfterError::Date(DateError::FiftyYearWindow)),
    ),
  ] {
    assert_eq!(
      shim_parse_retry_after_from(
        black_box(b"Friday, 31-Dec-99 23:59:59 GMT".as_slice()),
        black_box(now)
      ),
      want
    );
    assert_eq!(
      shim_parse_retry_after_from(black_box(b"120".as_slice()), black_box(now)),
      Ok(RetryAfter::Delay(120))
    );
  }
}

no_panic_shim! {
  /// Shim over `RetryAfter::seconds_from` — the wait a `Retry-After` value
  /// names, counted from the instant its response was received: a delay as it
  /// stands, or the date's epoch conversion and an exact `abs_diff` behind the
  /// floor at zero.
  ///
  /// The receiver arrives as an opaque REFERENCE and the instant opaque beside
  /// it, so neither which variant it is nor which side of the date the instant
  /// lies on is a constant here: both arms are compiled, and both sides of the
  /// floor. Parsing is left out, for the reason `shim_format_imf_fixdate`
  /// gives.
  ///
  /// Answers the wait, so nothing here is optimized out as unused.
  fn shim_seconds_from(retry_after: &RetryAfter, received_unix_seconds: i64) -> u64 {
    retry_after.seconds_from(received_unix_seconds)
  }
}

#[test]
fn seconds_from_is_panic_free() {
  let last_second_of_1999 =
    RetryAfter::At(HttpDate::from_unix_seconds(LAST_SECOND_OF_1999).expect("1999-12-31T23:59:59Z"));
  // A date with the instant two minutes before it, at it, and after it, and
  // from both ends of `i64`. The earliest is the one whose true answer no
  // `i64` holds.
  for (received, want) in [
    (946_684_679, 120),
    (LAST_SECOND_OF_1999, 0),
    (946_684_899, 0),
    (i64::MIN, 9_223_372_037_801_460_607),
    (i64::MAX, 0),
  ] {
    assert_eq!(
      shim_seconds_from(black_box(&last_second_of_1999), black_box(received)),
      want
    );
  }
  // A delay, the same wait from every instant.
  for received in [i64::MIN, 0, i64::MAX] {
    assert_eq!(
      shim_seconds_from(black_box(&RetryAfter::Delay(u64::MAX)), black_box(received)),
      u64::MAX
    );
  }
}

// ── §13's validators, and §14's ranges ───────────────────────────────────────

no_panic_shim! {
  /// Shim over `validator::EntityTag::parse` — RFC 9110 §8.8.3's `entity-tag`,
  /// the leaf every conditional field's tag path bottoms out in.
  ///
  /// Returns the opaque tag's length with the weak flag folded in, so nothing
  /// here is optimized out as unused and neither accessor can be dropped.
  fn shim_entity_tag(value: &[u8]) -> usize {
    match EntityTag::parse(value) {
      Ok(tag) => tag
        .opaque_tag()
        .len()
        .wrapping_add(usize::from(tag.is_weak())),
      Err(_) => 0,
    }
  }
}

#[test]
fn entity_tag_is_panic_free() {
  // §8.8.3's own two forms, and the shortest tag the grammar admits.
  assert!(shim_entity_tag(black_box(br#""xyzzy""#.as_slice())) > 0);
  assert!(shim_entity_tag(black_box(br#"W/"xyzzy""#.as_slice())) > 0);
  assert_eq!(shim_entity_tag(black_box(br#""""#.as_slice())), 0);
  // Each refusal on its own: no marks, one mark, a lone `W/`, a lowercase `w/`
  // (`weak = %s"W/"` is case-SENSITIVE), a byte outside `etagc`, and a
  // `quoted-string`-style escape, which an `entity-tag` does not admit.
  for refused in [
    b"xyzzy".as_slice(),
    br#""xyzzy"#,
    b"W/",
    br#"w/"xyzzy""#,
    b"\"xy\x7fzy\"",
    br#""xy\"zy""#,
    b"",
    &[0xffu8, 0x22, 0x00],
  ] {
    assert_eq!(shim_entity_tag(black_box(refused)), 0);
  }
}

no_panic_shim! {
  /// Shim over `validator::TagList::parse` — §13.1.1's and §13.1.2's
  /// `"*" / #entity-tag`, driven through the accessor walk as well, since the
  /// slots are read back one index at a time.
  ///
  /// Returns the bytes it read, so nothing here is optimized out as unused.
  fn shim_tag_list(value: &[u8]) -> usize {
    let Ok(list) = TagList::parse(value) else {
      return 0;
    };
    if list.is_star() {
      return 1;
    }
    let mut seen = 0usize;
    // One past the end as well: `get` answers `None` there, and an index the
    // caller chose is exactly the shape a bounds check has to survive.
    for index in 0..=list.len() {
      if let Some(tag) = list.get(index) {
        seen = seen.wrapping_add(tag.opaque_tag().len());
      }
    }
    seen
  }
}

#[test]
fn tag_list_is_panic_free() {
  // §13.1.1's own three examples.
  assert!(shim_tag_list(black_box(br#""xyzzy""#.as_slice())) > 0);
  assert!(shim_tag_list(black_box(br#""xyzzy", "r2d2xxxx", "c3piozzzz""#.as_slice())) > 0);
  assert_eq!(shim_tag_list(black_box(b"*".as_slice())), 1);
  // §5.6.1.2's empty elements, which spend no slot, and the empty list the
  // grammar still admits.
  assert!(shim_tag_list(black_box(br#", ,"xyzzy", ,"#.as_slice())) > 0);
  assert_eq!(shim_tag_list(black_box(b"".as_slice())), 0);
  // Exactly `MAX_TAGS`, and one past it: the second is the refusal that
  // constant documents, and it is the loop's own boundary.
  let mut full = std::vec::Vec::new();
  for _ in 0..http_semantics::validator::MAX_TAGS {
    full.extend_from_slice(br#""a","#);
  }
  full.pop();
  assert!(shim_tag_list(black_box(full.as_slice())) > 0);
  full.extend_from_slice(br#","a""#);
  assert_eq!(shim_tag_list(black_box(full.as_slice())), 0);
  // A member that is not an `entity-tag`, `*` beside another value (§13.1.1's
  // own closing note), and bytes that are not ASCII at all.
  for refused in [
    b"not-a-tag".as_slice(),
    br#""a", *"#,
    b"*, *",
    &[0xffu8, 0x2c, 0x22],
  ] {
    assert_eq!(shim_tag_list(black_box(refused)), 0);
  }
}

no_panic_shim! {
  /// Shim over `range::RangesSpecifier::parse` — §14.1.1's grammar with
  /// §14.1.2's digit-string validity, the deepest arithmetic-free walk this
  /// cycle adds.
  ///
  /// Returns the range-spec count so nothing here is optimized out as unused,
  /// with the non-`bytes` set's length folded in so `other_range_set` is
  /// reached too — a specifier under another unit holds no specs at all, and a
  /// count alone would report it as a refusal.
  fn shim_ranges_specifier(value: &[u8]) -> usize {
    match RangesSpecifier::parse(value) {
      Ok(spec) => spec
        .len()
        .wrapping_add(spec.other_range_set().map_or(0, <[u8]>::len))
        .wrapping_add(spec.unit().len()),
      Err(_) => 0,
    }
  }
}

no_panic_shim! {
  /// Shim over `range::RangesSpecifier::resolve` — §14.1.2's satisfiability and
  /// its two normalisations, which are this crate's only new checked
  /// arithmetic. Separate from the parse above so that each fails for the code
  /// it names.
  ///
  /// `complete_length` and the index both arrive opaque, so neither
  /// `checked_sub` nor the slot lookup is a constant here — the length is the
  /// whole of `u64` rather than a plausible representation size, and the index
  /// runs past the end.
  ///
  /// Returns the resolved positions so nothing here is optimized out as unused.
  fn shim_resolve(value: &[u8], index: usize, complete_length: u64) -> u64 {
    let Ok(spec) = RangesSpecifier::parse(value) else {
      return 0;
    };
    match spec.resolve(index, complete_length) {
      Some(Resolved::Range(first, last)) => first.wrapping_add(last).wrapping_add(1),
      Some(Resolved::EmptyRepresentation) => 2,
      Some(Resolved::Unsatisfiable) => 3,
      None => 0,
    }
  }
}

#[test]
fn ranges_specifier_is_panic_free() {
  // §14.1.1's own example, both forms of `range-spec`, and a unit that is not
  // `bytes` — which is the one input that reaches `other_range_set`.
  assert!(shim_ranges_specifier(black_box(b"bytes=0-499".as_slice())) > 0);
  assert!(shim_ranges_specifier(black_box(b"bytes=0-499, -500, 9500-".as_slice())) > 0);
  assert!(shim_ranges_specifier(black_box(b"exampleunit=1.2-4.3".as_slice())) > 0);
  // Erratum 7306's OWS after the `=`, which belongs to neither side.
  assert!(shim_ranges_specifier(black_box(b"bytes=  0-499".as_slice())) > 0);
  // Exactly `MAX_RANGE_SPECS`, then one past it.
  assert!(shim_ranges_specifier(black_box(b"bytes=0-,1-,2-,3-,4-,5-,6-,7-".as_slice())) > 0);
  assert_eq!(
    shim_ranges_specifier(black_box(b"bytes=0-,1-,2-,3-,4-,5-,6-,7-,8-".as_slice())),
    0
  );
  // A numeral past `u64::MAX` is NOT a refusal here, unlike in a
  // `Content-Range`: §14.1.2's "recipients MUST anticipate potentially large
  // decimal numerals and prevent parsing errors due to integer conversion
  // overflows" is met by `Pos::Beyond`, a position above every length, so the
  // specifier parses and `resolve` below is where it settles.
  assert!(shim_ranges_specifier(black_box(b"bytes=18446744073709551616-".as_slice())) > 0);
  // Each refusal on its own: no `=`, a unit that is not a token, an empty
  // range-set under `bytes` and under another unit, a spec that is neither
  // form, and bytes that are not ASCII.
  for refused in [
    b"0-499".as_slice(),
    b"by tes=0-499",
    b"bytes=",
    b"bytes=,,",
    b"exampleunit=",
    b"bytes=abc",
    b"",
    &[0xffu8, 0x3d, 0x2d],
  ] {
    assert_eq!(shim_ranges_specifier(black_box(refused)), 0);
  }

  // §14.1.2's three answers, and the arithmetic under each. The length runs to
  // both ends of `u64` and the index past the last slot, because every one of
  // those is a value a caller may pass.
  for &(value, index, length) in &[
    // An int-range inside, at, and past the length; a last-pos at and past it.
    (b"bytes=0-499".as_slice(), 0usize, 10_000u64),
    (b"bytes=9500-", 0, 10_000),
    (b"bytes=0-99999", 0, 10_000),
    (b"bytes=10000-", 0, 10_000),
    (b"bytes=0-499", 0, 0),
    (b"bytes=0-499", 1, 10_000),
    // A first-pos and a last-pos no `u64` holds — `Pos::Beyond` on each side.
    (b"bytes=18446744073709551616-", 0, 10_000),
    (b"bytes=0-18446744073709551616", 0, 10_000),
    // Every suffix-range shape: zero, shorter than the length, longer than it,
    // past `u64`, and each against a zero length.
    (b"bytes=-0", 0, 10_000),
    (b"bytes=-500", 0, 10_000),
    (b"bytes=-99999", 0, 10_000),
    (b"bytes=-18446744073709551616", 0, 10_000),
    (b"bytes=-500", 0, 0),
    (b"bytes=-0", 0, 0),
    (b"bytes=-500", 0, u64::MAX),
    (b"bytes=0-499", 0, u64::MAX),
    // Nothing to resolve: another unit's set, and a value that did not parse.
    (b"exampleunit=1.2-4.3", 0, 10_000),
    (b"bytes=abc", 0, 10_000),
  ] {
    let _ = black_box(shim_resolve(
      black_box(value),
      black_box(index),
      black_box(length),
    ));
  }
  // The two answers a zero length separates, asserted rather than merely run.
  assert_eq!(
    shim_resolve(
      black_box(b"bytes=-500".as_slice()),
      black_box(0),
      black_box(0)
    ),
    2
  );
  assert_eq!(
    shim_resolve(
      black_box(b"bytes=0-499".as_slice()),
      black_box(0),
      black_box(0)
    ),
    3
  );
}

no_panic_shim! {
  /// Shim over `range::ContentRange::parse` — §14.4's `range-resp`,
  /// `unsatisfied-range` and the `other-range-resp` span it hands back unread,
  /// plus §14.4's own two validity rules, which the constructor applies.
  ///
  /// Returns the positions it read so nothing here is optimized out as unused.
  fn shim_content_range_parse(value: &[u8]) -> u64 {
    let Ok(range) = ContentRange::parse(value) else {
      return 0;
    };
    let (first, last) = range.incl_range().unwrap_or((0, 0));
    first
      .wrapping_add(last)
      .wrapping_add(range.complete_length().unwrap_or(0))
      .wrapping_add(range.unit().len() as u64)
      .wrapping_add(range.other_range_resp().map_or(0, <[u8]>::len) as u64)
      .wrapping_add(u64::from(range.is_unsatisfied()))
      .wrapping_add(1)
  }
}

no_panic_shim! {
  /// Shim over `range::ContentRange::encode` — §14.4's writing half, whose one
  /// size test stands between a caller's buffer and the value.
  ///
  /// The value arrives as an opaque REFERENCE and the buffer as an opaque
  /// slice, so neither the digits it spells nor the length it checks them
  /// against is a constant here. Reading is left OUT of this shim, for the
  /// reason `shim_format_imf_fixdate` states: a shim should fail for the code
  /// it names.
  ///
  /// Returns the byte count so nothing here is optimized out as unused.
  fn shim_content_range_encode(range: &ContentRange<'_>, out: &mut [u8]) -> usize {
    range.encode(out).unwrap_or_default()
  }
}

#[test]
fn content_range_is_panic_free() {
  // §14.4's own printed examples: a `range-resp` with a known length, one with
  // an unknown one, and an `unsatisfied-range`.
  for accepted in [
    b"bytes 42-1233/1234".as_slice(),
    b"bytes 42-1233/*",
    b"bytes */1234",
    b"bytes 0-0/1",
    // §14.6's own `other-range-resp`, which the digits do not admit and which
    // is handed back unread.
    b"exampleunit 1.2-4.3/25",
  ] {
    assert!(shim_content_range_parse(black_box(accepted)) > 0);
  }
  // Each refusal on its own: no `SP`, a unit that is not a token, a second `SP`
  // in another unit's span, an empty span, `*/​*` (neither alternative), a
  // last-pos below the first (§14.4's first validity rule), a range at or past
  // the complete length (its second), a numeral past `u64::MAX`, and non-ASCII.
  for refused in [
    b"bytes42-1233/1234".as_slice(),
    b"by tes 42-1233/1234",
    b"exampleunit 1.2 4.3/25",
    b"exampleunit ",
    b"bytes */*",
    b"bytes 1233-42/1234",
    b"bytes 42-1233/1000",
    b"bytes 42-18446744073709551616/*",
    b"bytes */18446744073709551616",
    b"bytes 42-1233",
    b"",
    &[0xffu8, 0x20, 0x2f],
  ] {
    assert_eq!(shim_content_range_parse(black_box(refused)), 0);
  }

  // The writer, over every form it spells, and over every buffer length up to
  // the exact one — `len` is opaque, so the size test is compiled rather than
  // folded.
  let mut out = [0u8; 64];
  for value in [
    b"bytes 42-1233/1234".as_slice(),
    b"bytes 42-1233/*",
    b"bytes */1234",
    b"bytes */18446744073709551615",
    b"exampleunit 1.2-4.3/25",
  ] {
    let range = ContentRange::parse(value).expect("a value this test supplies");
    let written = black_box(shim_content_range_encode(
      black_box(&range),
      black_box(&mut out[..]),
    ));
    assert!(written > 0);
    for len in 0..written {
      let mut short = [0u8; 64];
      assert_eq!(
        shim_content_range_encode(black_box(&range), black_box(&mut short[..len])),
        0
      );
    }
  }
}

// ── §11's authentication leaves ──────────────────────────────────────────────
//
// WHAT IS NOT PROVEN HERE, said where the coverage is claimed rather than left
// to be inferred from its absence — original issue 69 is the issue filed when a
// 3312-line file went unshimmed and nothing said so:
//
// * **`Display`.** `AuthError` and `ValueSpansFieldLines` derive theirs from
//   `thiserror`, and no shim in this file covers a `Display` impl — not
//   theirs, and not `TagError`'s or `RangeError`'s either. Formatting a
//   fixed string is not a leaf this file proves; it is one no shim has been
//   written for.
// * **Every instantiation but one, for the two generic entry points.**
//   `challenges` and `auth_info` take `I: IntoIterator<Item = &'a [u8]>` and
//   monomorphize per `I`. The shims below drive ONE — the `Copied<Iter<'_,
//   &[u8]>>` a slice gives — so what is proven is the walk's own code compiled
//   against that iterator. A caller handing them another iterator type gets a
//   second instantiation, and no `#[no_panic]` guard was ever put on it. The
//   crate's other list walks are in the same position; this is the first place
//   it is written down.
//
// What IS proven beyond the five shims' own names: `auth::token68` — the
// READING, as against `token68_end`'s run — and `Credential::read`,
// `BodyLines`, `SeenNames`, `ParamWalk` and the `Challenges`/`AuthInfo` steps
// have no shim of their own and need none. `credentials`, `challenges` and
// `auth_info` are their only entrances, and the fat LTO these steps run under
// inlines them into the three shims that drive those. That is coverage by
// inlining, and it is the same claim every other shim in this file makes
// about the leaves beneath its own entry point.

no_panic_shim! {
  /// Shim over `auth::auth_param` — RFC 9110 §11.2's
  /// `auth-param = token BWS "=" BWS ( token / quoted-string )`, read over one
  /// list element with the list's own `OWS` already off both ends.
  ///
  /// Reached through the `__no_panic_internals` forwarder: the walks above it
  /// are the crate's entry points and this is not, so it stays `pub(crate)`.
  ///
  /// `tail` is the `ValueTail` the `__no_panic_internals` forwarder mirrors the
  /// crate-private one as, and it is driven ALL THREE ways below. It is what
  /// separates a quoted value RFC 9110 §5.2's field-line join closed on a
  /// later line from one that closed there and then ran on past its close, and
  /// from one that never closes at all; the three take different exits. An
  /// enum, so there is no fourth value to drive and no arm that swallows one.
  ///
  /// Returns the bytes it read with `value()`'s answer folded in, so nothing
  /// here is optimized out as unused and neither accessor can be dropped.
  fn shim_auth_param(element: &[u8], tail: ValueTail) -> usize {
    let Ok(param) = auth_param(element, tail) else {
      return 0;
    };
    param.name().len().wrapping_add(match param.value() {
      Ok(ParamValue::Token(bytes) | ParamValue::Quoted(bytes)) => bytes.len(),
      // `#[non_exhaustive]`: `None` is unreachable for an `auth-param` — the
      // production names a value — and carries no bytes in any case, and
      // neither does a variant this file has not been taught yet.
      Ok(_) => 0,
      // The value crossed the join, so it is real and is not one slice.
      Err(_) => 1,
    })
  }
}

#[test]
fn auth_param_is_panic_free() {
  // RFC 9110 §11.2's two notations, and the §5.6.3 BWS a recipient removes
  // before interpreting the element — which is this production's own, and is
  // what §5.6.6's `parameter` walker refuses.
  let ends = ValueTail::Ends;
  assert!(shim_auth_param(black_box(br#"realm="x""#.as_slice()), black_box(ends)) > 0);
  assert!(shim_auth_param(black_box(b"realm=x".as_slice()), black_box(ends)) > 0);
  assert!(
    shim_auth_param(
      black_box(b"realm \t = \t \"x\"".as_slice()),
      black_box(ends)
    ) > 0
  );
  // A `quoted-pair`, which an `auth-param` value admits.
  assert!(shim_auth_param(black_box(br#"nonce="a\"b""#.as_slice()), black_box(ends)) > 0);
  // The join, all three ways: a value still open where the element ends is a
  // parameter when a later field line closed it and the element ended at that
  // close, a fault when bytes other than the list's own `OWS` stood behind the
  // close, and a fault when nothing closed it at all.
  assert!(
    shim_auth_param(
      black_box(b"opaque=\"a".as_slice()),
      black_box(ValueTail::Continues)
    ) > 0
  );
  assert_eq!(
    shim_auth_param(
      black_box(b"opaque=\"a".as_slice()),
      black_box(ValueTail::Trails)
    ),
    0
  );
  assert_eq!(
    shim_auth_param(black_box(b"opaque=\"a".as_slice()), black_box(ends)),
    0
  );
  // Each refusal on its own, and under every reading of the tail: no `=`, an
  // `=` with no value behind it, a name that is not a token, bytes behind a
  // closed string, a byte RFC 9110 §5.6.4 forbids inside one, nothing at all,
  // and bytes that are not ASCII.
  for refused in [
    b"realm".as_slice(),
    b"realm=",
    b"re alm=x",
    br#"realm="x"y"#,
    b"realm=\"a\x00b\"",
    b"",
    &[0xffu8, 0x3d, 0x22],
  ] {
    for tail in [ValueTail::Ends, ValueTail::Continues, ValueTail::Trails] {
      assert_eq!(shim_auth_param(black_box(refused), black_box(tail)), 0);
    }
  }
}

no_panic_shim! {
  /// Shim over `auth::token68_end` — the RUN behind RFC 9110 §11.2's
  /// `token68 = 1*( ALPHA / DIGIT / "-" / "." / "_" / "~" / "+" / "/" ) *"="`,
  /// which is two loops with no way back to the first.
  ///
  /// `at` arrives opaque and is driven PAST the end of `value`, because it is
  /// a cursor the caller carries and a bounds check on it is exactly what this
  /// has to survive.
  ///
  /// The READING built on that run — whether the bytes it names are taken as a
  /// `token68` at all — is `auth::token68`'s, and it has no shim of its own:
  /// it is reachable only through `credentials` and `challenges`, whose shims
  /// inline it.
  ///
  /// Returns the end it found, so nothing here is optimized out as unused.
  /// `None` and `Some(0)` are one answer here and cannot be confused: the run
  /// has a floor of one byte, so no `Some` this can return is zero.
  fn shim_token68_end(value: &[u8], at: usize) -> usize {
    token68_end(value, at).unwrap_or(0)
  }
}

#[test]
fn token68_end_is_panic_free() {
  // RFC 9110 §11.2's own shapes: a base64 run with padding, one without, and
  // the pad alone — which is not a run with an empty alphabet part but no run
  // at all, since `1*` puts a floor of one byte under it.
  assert_eq!(
    shim_token68_end(black_box(b"dGVzdA==".as_slice()), black_box(0)),
    8
  );
  assert_eq!(
    shim_token68_end(black_box(b"mF_9.B5f-4.1JqM".as_slice()), black_box(0)),
    15
  );
  assert_eq!(
    shim_token68_end(black_box(b"====".as_slice()), black_box(0)),
    0
  );
  // The pad is a tail and not a byte of the alphabet, so a run does not
  // resume behind one.
  assert_eq!(
    shim_token68_end(black_box(b"a=b".as_slice()), black_box(0)),
    2
  );
  // A cursor inside the value, at its end, and past it — the last is the
  // bounds check a caller's own arithmetic can hand this.
  assert_eq!(
    shim_token68_end(black_box(b"ab.cd".as_slice()), black_box(2)),
    5
  );
  assert_eq!(
    shim_token68_end(black_box(b"ab".as_slice()), black_box(2)),
    0
  );
  assert_eq!(
    shim_token68_end(black_box(b"ab".as_slice()), black_box(usize::MAX)),
    0
  );
  // No run at all: a byte outside both the alphabet and the pad, empty input,
  // and bytes that are not ASCII.
  assert_eq!(
    shim_token68_end(black_box(b"!x".as_slice()), black_box(0)),
    0
  );
  assert_eq!(shim_token68_end(black_box(b"".as_slice()), black_box(0)), 0);
  assert_eq!(
    shim_token68_end(black_box([0xffu8, 0x3d].as_slice()), black_box(0)),
    0
  );
}

no_panic_shim! {
  /// Shim over `auth::credentials` — RFC 9110 §11.6.2's `Authorization` and
  /// §11.7.2's `Proxy-Authorization`, whose value is ONE credential.
  ///
  /// Driven through the whole production: the scheme, §11.2's choice between
  /// a `token68` and a `#auth-param` list, the parameter walk, and the
  /// one-name-once record `Credential::read` spends before the value exists.
  /// Every accessor is read, so none of them can be dropped.
  ///
  /// Returns the bytes it read, so nothing here is optimized out as unused.
  fn shim_credentials(value: &[u8]) -> usize {
    let Ok(credential) = credentials(value) else {
      return 0;
    };
    let mut seen = credential.scheme().len();
    seen = seen.wrapping_add(usize::from(credential.scheme_is("basic")));
    seen = seen.wrapping_add(credential.token68().map_or(0, <[u8]>::len));
    for param in credential.params() {
      seen = seen.wrapping_add(param.name().len());
      seen = seen.wrapping_add(match param.value() {
        Ok(ParamValue::Token(bytes) | ParamValue::Quoted(bytes)) => bytes.len(),
        Ok(_) => 0,
        Err(_) => 1,
      });
    }
    seen.wrapping_add(1)
  }
}

#[test]
fn credentials_is_panic_free() {
  // RFC 9110 §11.2's two body forms, and the bare scheme its `[ … ]` admits.
  assert!(shim_credentials(black_box(b"Basic dGVzdA==".as_slice())) > 0);
  assert!(shim_credentials(black_box(br#"Newauth realm="apps", type=1"#.as_slice())) > 0);
  assert!(shim_credentials(black_box(b"Negotiate".as_slice())) > 0);
  // §11.2's other `token68` shapes, including the trailing-`=` case that reads
  // like a parameter whose value went missing and is not one.
  assert!(shim_credentials(black_box(b"Bearer mF_9.B5f-4.1JqM".as_slice())) > 0);
  assert!(shim_credentials(black_box(b"Scheme foo=".as_slice())) > 0);
  // Empty elements in quantity, which RFC 9110 §5.6.1.2 has a recipient ignore
  // and which spend no slot of the one-name-once record.
  assert!(shim_credentials(black_box(b"Basic ,, a=1 ,, b=2 ,,".as_slice())) > 0);
  // The HTAB that IS the OWS §5.6.1.2 hangs on the section's first comma, so
  // the section opens on the empty first element in front of it.
  assert!(shim_credentials(black_box(b"Basic \t, type=1".as_slice())) > 0);
  // Exactly `MAX_PARAMS_PER_CREDENTIAL` names, and one past it.
  assert!(
    shim_credentials(black_box(
      b"Basic a=1,b=2,c=3,d=4,e=5,f=6,g=7,h=8,i=9,j=10,k=11,l=12,m=13,n=14,o=15,p=16".as_slice()
    )) > 0
  );
  assert_eq!(
    shim_credentials(black_box(
      b"Basic a=1,b=2,c=3,d=4,e=5,f=6,g=7,h=8,i=9,j=10,k=11,l=12,m=13,n=14,o=15,p=16,q=17"
        .as_slice()
    )),
    0
  );
  // Each refusal on its own: no scheme, a scheme glued to an `=`, the HTAB
  // after `1*SP` that reaches an element rather than the comma RFC 9110
  // §5.6.1.2 would hang it on, a repeated name under
  // §11.2's case-insensitive fold, the trailing comma this field has no list
  // to make an empty element of, a second credential where a parameter name
  // belongs, an unterminated quoted value, one that closed with bytes behind
  // its close, a byte §5.6.4 forbids inside one, nothing at all, and bytes
  // that are not ASCII.
  for refused in [
    b"=x".as_slice(),
    b"Basic=1",
    b"Basic \ta=1",
    b"Basic a=1, A=2",
    b"Basic dGVzdA==,",
    b"Basic x=1, Digest y=2",
    b"Basic a=\"1",
    b"Basic a=\"x,y\"junk",
    b"Basic a=\"\x00\"",
    b"",
    &[0xffu8, 0x20, 0x3d],
  ] {
    assert_eq!(shim_credentials(black_box(refused)), 0);
  }
}

no_panic_shim! {
  /// Shim over `auth::challenges` — RFC 9110 §11.6.1's `WWW-Authenticate` and
  /// §11.7.1's `Proxy-Authenticate`, driven over the field's LINES and through
  /// every step of the walk: the boundary rule that decides what each comma
  /// separates, the §5.2 join between two lines, the region collection behind
  /// a challenge, and the seek that finds where a FAILED challenge ends.
  ///
  /// The loop goes on past an error rather than stopping at the first, and
  /// that is coverage rather than tidiness: this walk reports one fault per
  /// challenge and continues, so a shim that broke would leave the recovery
  /// path — `seek`, and the boundary rule run over a scan that collects
  /// nothing — out of the binary and out of the proof.
  ///
  /// Returns the bytes it read, so nothing here is optimized out as unused.
  fn shim_challenges(lines: &[&[u8]]) -> usize {
    let mut seen = 0usize;
    for challenge in challenges(lines.iter().copied()) {
      let Ok(credential) = challenge else {
        continue;
      };
      seen = seen.wrapping_add(credential.scheme().len());
      seen = seen.wrapping_add(usize::from(credential.scheme_is("basic")));
      seen = seen.wrapping_add(credential.token68().map_or(0, <[u8]>::len));
      for param in credential.params() {
        seen = seen.wrapping_add(param.name().len());
        seen = seen.wrapping_add(match param.value() {
          Ok(ParamValue::Token(bytes) | ParamValue::Quoted(bytes)) => bytes.len(),
          Ok(_) => 0,
          Err(_) => 1,
        });
      }
    }
    seen
  }
}

#[test]
fn challenges_is_panic_free() {
  // RFC 9110 §11.6.1's own printed value, whose commas mean both things at
  // once — a parameter of the challenge already open, and the scheme of the
  // next one.
  assert!(
    shim_challenges(black_box(&[
      br#"Basic realm="simple", Newauth realm="apps", type=1, title="Login to \"apps\"""#
        .as_slice()
    ]))
      > 0
  );
  // One challenge split at an element boundary by §5.2's join, and a quoted
  // value carried across that join — which `value()` reports and `name()`
  // survives.
  assert!(shim_challenges(black_box(&[b"Basic a=1".as_slice(), b"b=2"])) > 0);
  assert!(shim_challenges(black_box(&[b"Basic a=\"long".as_slice(), b"tail\""])) > 0);
  // A string left open at the join with its escape spent by the join's own
  // comma, so the next line's leading DQUOTE closes it.
  assert!(shim_challenges(black_box(&[b"Basic p=\"a\\".as_slice(), b"\", x=1"])) > 0);
  // A value that closed across the join with bytes behind that close, which
  // ends the first challenge's own reading and not the walk: those bytes are
  // taken raw to the comma that ends them, so `Newauth` behind it is read.
  assert!(
    shim_challenges(black_box(&[
      b"Basic a=\"x".as_slice(),
      b"y\"junk, Newauth c=3"
    ]))
      > 0
  );
  // The same, with a DQUOTE among those bytes — which opens no string, at each
  // of the three entrances to that rule: behind a close the join carried over,
  // behind one on the line the element began on, and inside the run a seek
  // recovers a refused challenge through.
  assert!(
    shim_challenges(black_box(&[
      b"Basic realm=x, Broken a=\"q".as_slice(),
      b"r\"junk\", Digest realm=z"
    ]))
      > 0
  );
  assert!(
    shim_challenges(black_box(&[
      b"Basic a=\"x\"ju\"nk, Digest realm=z".as_slice()
    ]))
      > 0
  );
  assert!(shim_challenges(black_box(&[b"=x\"j\x00unk, Digest realm=z".as_slice()])) > 0);
  // A DQUOTE where RFC 9110 §11.2 admits no string at all, so the element ends
  // at a RAW comma: on the line it began on, and across §5.2's join, where a
  // string would otherwise have carried it over a whole field line.
  assert!(shim_challenges(black_box(&[b"Basic a=x\"y, Digest realm=z".as_slice()])) > 0);
  assert!(shim_challenges(black_box(&[b"Basic a=x\"y".as_slice(), b"Digest realm=z"])) > 0);
  // Empty lines, OWS-only lines and empty elements, which spend no entry.
  assert!(
    shim_challenges(black_box(&[
      b"Basic a=1".as_slice(),
      b"",
      b" ",
      b",,",
      b"b=2"
    ]))
      > 0
  );
  // A `token68` body, and the trailing comma this field DOES have a list to
  // make an empty element of.
  assert!(shim_challenges(black_box(&[b"Basic dGVzdA==,".as_slice()])) > 0);
  // The OWS RFC 9110 §5.6.1.2 hangs on a comma, at each of the two edges that
  // read it: behind the scheme, where the challenge is bare and the comma ends
  // its element, and behind `1*SP`, where the parameter section opens on the
  // empty first element in front of that comma.
  assert!(shim_challenges(black_box(&[b"Basic\t, Newauth x=1".as_slice()])) > 0);
  assert!(shim_challenges(black_box(&[b"Basic \t, type=1".as_slice()])) > 0);
  // A fault, and the challenge behind it: the walk reports one and goes on,
  // which is the seek this drives.
  assert!(
    shim_challenges(black_box(&[
      b"Basic a=1, =x, type=b, Newauth c=1".as_slice()
    ]))
      > 0
  );
  // Exactly `MAX_CHALLENGE_LINES` lines of one challenge, then one past it.
  let split: [&[u8]; 17] = [
    b"Basic a=1",
    b"b=2",
    b"c=3",
    b"d=4",
    b"e=5",
    b"f=6",
    b"g=7",
    b"h=8",
    b"i=9",
    b"j=10",
    b"k=11",
    b"l=12",
    b"m=13",
    b"n=14",
    b"o=15",
    b"p=16",
    b"q=17",
  ];
  assert!(shim_challenges(black_box(&split[..16])) > 0);
  assert_eq!(shim_challenges(black_box(&split[..])), 0);
  // A scan that fails inside a quoted-string on a byte RFC 9110 §5.6.4
  // forbids: that fault refuses the challenge and the same seek runs, so this
  // drives the recovery rather than an early return out of the walk. The
  // challenge in FRONT of it is what is handed back — the string the %x00
  // sealed holds every comma behind itself, so nothing behind the fault is
  // yielded, and a value with no challenge in front would count zero while
  // exercising the same path.
  assert!(
    shim_challenges(black_box(&[
      b"Basic p=1, Bearer a=\"\x00\", Digest b=2".as_slice()
    ]))
      > 0
  );
  // Its pair, which must NOT take that path: `obs-text` IS `qdtext`, so the
  // string closes, the comma inside it is data, and one challenge with one
  // parameter is what comes back.
  assert!(shim_challenges(black_box(&[b"Basic a=\"\xff, Digest b=2\"".as_slice()])) > 0);
  // Values with nothing to hand back: every element refused, no lines at all,
  // one empty line, and bytes that are not ASCII.
  assert_eq!(shim_challenges(black_box(&[b"=x".as_slice()])), 0);
  assert_eq!(shim_challenges(black_box(&[])), 0);
  assert_eq!(shim_challenges(black_box(&[b"".as_slice()])), 0);
  assert_eq!(
    shim_challenges(black_box(&[[0xffu8, 0x2c, 0x20].as_slice()])),
    0
  );
}

no_panic_shim! {
  /// Shim over `auth::auth_info` — RFC 9110 §11.6.3's `Authentication-Info`,
  /// which is a `#auth-param` list and nothing else: no scheme in front of it,
  /// and so no `token68` reading to choose.
  ///
  /// Driven over the field's LINES, so the §5.2 join is crossed here too, and
  /// through the one-name-once record this walk carries ACROSS the parameters
  /// it hands out one at a time — the difference from the other two entry
  /// points, which spend theirs before their value exists.
  ///
  /// RFC 9110 §11.6.3 gives this field's parameters the "syntax defined in
  /// Section 11.3". They are not defined there: §11.3 is Challenge and
  /// Response, and the production is in §11.2 — which is the section this file
  /// and the module both cite.
  ///
  /// Returns the bytes it read, so nothing here is optimized out as unused.
  fn shim_auth_info(lines: &[&[u8]]) -> usize {
    let mut seen = 0usize;
    for param in auth_info(lines.iter().copied()) {
      let Ok(param) = param else { break };
      seen = seen.wrapping_add(param.name().len());
      seen = seen.wrapping_add(match param.value() {
        Ok(ParamValue::Token(bytes) | ParamValue::Quoted(bytes)) => bytes.len(),
        Ok(_) => 0,
        Err(_) => 1,
      });
    }
    seen
  }
}

#[test]
fn auth_info_is_panic_free() {
  // A list on one line, and the same list split by §5.2's join at an element
  // boundary and inside a quoted value.
  assert!(shim_auth_info(black_box(&[br#"nextnonce="x", qop=auth"#.as_slice()])) > 0);
  assert!(shim_auth_info(black_box(&[b"nextnonce=x".as_slice(), b"qop=auth"])) > 0);
  assert!(shim_auth_info(black_box(&[b"rspauth=\"a".as_slice(), b"b\", qop=auth"])) > 0);
  // Empty elements, empty lines and OWS-only lines, which spend no slot.
  assert!(shim_auth_info(black_box(&[b", a=1 ,,".as_slice(), b"", b" ", b"b=2"])) > 0);
  // Exactly `MAX_PARAMS_PER_CREDENTIAL` names, then one past it — the second is the
  // refusal that constant documents, reported AT the parameter that broke it.
  assert!(
    shim_auth_info(black_box(&[
      b"a=1,b=2,c=3,d=4,e=5,f=6,g=7,h=8,i=9,j=10,k=11,l=12,m=13,n=14,o=15,p=16".as_slice()
    ]))
      > 0
  );
  assert!(
    shim_auth_info(black_box(&[
      b"a=1,b=2,c=3,d=4,e=5,f=6,g=7,h=8,i=9,j=10,k=11,l=12,m=13,n=14,o=15,p=16,q=17".as_slice()
    ]))
      > 0
  );
  // A repeated name under RFC 9110 §11.2's case-insensitive fold. The walk
  // reports it AT the parameter that broke the rule, so the one in front of
  // the repeat was handed over already and this is not a value with nothing
  // in it.
  assert!(shim_auth_info(black_box(&[b"a=1, A=2".as_slice()])) > 0);
  // Nothing to hand back: an element that is no parameter at the head of the
  // list, a value that closed across RFC 9110 §5.2's join with bytes behind
  // that close, a byte §5.6.4 forbids inside a quoted-string, no lines at all,
  // one empty line, and bytes that are not ASCII.
  assert_eq!(shim_auth_info(black_box(&[b"realm".as_slice()])), 0);
  assert_eq!(
    shim_auth_info(black_box(&[b"a=\"x".as_slice(), b"y\"junk"])),
    0
  );
  // The same with a DQUOTE among those bytes, which opens no string of its
  // own: once behind a close §5.2's join carried over, and once behind one on
  // the line the element began on.
  assert_eq!(
    shim_auth_info(black_box(&[b"a=\"x".as_slice(), b"y\" \"z, b=2"])),
    0
  );
  assert_eq!(
    shim_auth_info(black_box(&[b"a=\"x\"ju\"nk, b=2".as_slice()])),
    0
  );
  // And a DQUOTE at a position RFC 9110 §11.2 admits no value at, which opens
  // no string either: the element ends at the raw comma and derives nothing.
  assert_eq!(shim_auth_info(black_box(&[b"a=x\"y, b=2".as_slice()])), 0);
  assert_eq!(shim_auth_info(black_box(&[b"a=\"\x00\"".as_slice()])), 0);
  assert_eq!(shim_auth_info(black_box(&[])), 0);
  assert_eq!(shim_auth_info(black_box(&[b"".as_slice()])), 0);
  assert_eq!(
    shim_auth_info(black_box(&[[0xffu8, 0x3d, 0x22].as_slice()])),
    0
  );
}

// ── §12.5's bare-element negotiation fields ───────────────────────────────────

no_panic_shim! {
  /// Shim over `negotiation::accept_encoding` — RFC 9110 §12.5.3's
  /// `Accept-Encoding  = #( codings [ weight ] )`, driven over a field's LINES
  /// so that one body holds the §5.6.1 split, the cut between an element and
  /// its `[ weight ]`, and §12.4.2's `qvalue` reader behind that.
  ///
  /// Driven through `Copied`, and every other shim over this module through an
  /// adapter of its own, for the reason this file's `fn`-pointer section gives:
  /// two shims sharing ONE instantiation of a walk that calls its rule through
  /// a pointer is the shape that empties both proofs at once. The walk here
  /// carries no `fn` pointer for an indirect call to survive on — its element
  /// rule is an enum matched inside — so this is the remedy applied where the
  /// hazard is not currently present, which keeps the proof from depending on
  /// that staying true.
  ///
  /// Returns what it read, so a call whose result is dead cannot take the
  /// shim's body with it.
  fn shim_accept_encoding(lines: &[&[u8]]) -> usize {
    let mut seen = 0usize;
    for item in accept_encoding(lines.iter().copied()) {
      let Ok(preference) = item else { break };
      seen = seen.wrapping_add(preference.name().map_or(0, str::len));
      seen = seen.wrapping_add(usize::from(preference.weight().thousandths()));
    }
    seen
  }
}

#[test]
fn accept_encoding_is_panic_free() {
  // A conforming field: the wildcard, `identity`, and a weight at each of
  // §12.4.2's two `qvalue` alternatives.
  assert_eq!(
    shim_accept_encoding(black_box(&[
      b"gzip;q=1.0, identity; q=0.5, *;q=0".as_slice()
    ])),
    1512
  );
  // Spread over RFC 9110 §5.2's field lines, including an empty one.
  assert_eq!(
    shim_accept_encoding(black_box(&[b"compress".as_slice(), b"", b"gzip;q=0.001"])),
    1013
  );
  // Every fault the walk has, each latching the walk at its own member.
  assert_eq!(shim_accept_encoding(black_box(&[b"gz ip".as_slice()])), 0);
  assert_eq!(
    shim_accept_encoding(black_box(&[b"gzip;p=1".as_slice()])),
    0
  );
  assert_eq!(
    shim_accept_encoding(black_box(&[b"gzip;q=\"0.5\"".as_slice()])),
    0
  );
  assert_eq!(
    shim_accept_encoding(black_box(&[b"gzip;q=1.5".as_slice()])),
    0
  );
  // The element boundaries §5.6.1.2 skips, and the empty field.
  assert_eq!(
    shim_accept_encoding(black_box(&[b", ,gzip, ,".as_slice()])),
    1004
  );
  assert_eq!(shim_accept_encoding(black_box(&[])), 0);
  assert_eq!(shim_accept_encoding(black_box(&[b"".as_slice()])), 0);
  // Bytes no `token` holds, at the head and inside the weight.
  assert_eq!(
    shim_accept_encoding(black_box(&[[0xffu8, 0x3b, 0x71].as_slice()])),
    0
  );
  assert_eq!(
    shim_accept_encoding(black_box(&[
      [0x67u8, 0x3b, 0x71, 0x3d, 0x30, 0x2e, 0xff].as_slice()
    ])),
    0
  );
}

no_panic_shim! {
  /// Shim over `negotiation::accept_language` — RFC 9110 §12.5.4's
  /// `Accept-Language = #( language-range [ weight ] )`, whose element rule is
  /// RFC 4647 §2.1's and is the other arm of the enum
  /// `shim_accept_encoding` drives the first of.
  ///
  /// `map(|line| *line)` where `copied()` reads better, and clippy says so, for
  /// the precaution `shim_accept_encoding` gives and this file's `fn`-pointer
  /// section explains: one adapter type per shim keeps each its own
  /// instantiation of the generic walk beneath it, so no two proofs here could
  /// be emptied together even if that walk took its rule as a pointer. Between
  /// the two shims `Copied` and `Map` are both covered.
  ///
  /// Returns what it read, so a call whose result is dead cannot take the
  /// shim's body with it.
  #[allow(clippy::map_clone)]
  fn shim_accept_language(lines: &[&[u8]]) -> usize {
    let mut seen = 0usize;
    for item in accept_language(lines.iter().map(|line| *line)) {
      let Ok(preference) = item else { break };
      seen = seen.wrapping_add(preference.name().map_or(0, str::len));
      seen = seen.wrapping_add(usize::from(preference.weight().thousandths()));
    }
    seen
  }
}

#[test]
fn accept_language_is_panic_free() {
  // RFC 9110 §12.5.4's own example, and the same list over RFC 9110 §5.2's
  // field lines.
  assert_eq!(
    shim_accept_language(black_box(&[b"da, en-gb;q=0.8, en;q=0.7".as_slice()])),
    2509
  );
  assert_eq!(
    shim_accept_language(black_box(&[b"da".as_slice(), b"", b"en-gb;q=0.8"])),
    1807
  );
  // The wildcard, which carries no name.
  assert_eq!(
    shim_accept_language(black_box(&[b"*;q=0.5".as_slice()])),
    500
  );
  // Each way RFC 4647 §2.1's two subtag positions refuse a name, and the weight
  // faults behind a name it accepts.
  assert_eq!(shim_accept_language(black_box(&[b"1-en".as_slice()])), 0);
  assert_eq!(
    shim_accept_language(black_box(&[b"abcdefghi".as_slice()])),
    0
  );
  assert_eq!(shim_accept_language(black_box(&[b"en--gb".as_slice()])), 0);
  assert_eq!(shim_accept_language(black_box(&[b"en;p=1".as_slice()])), 0);
  assert_eq!(
    shim_accept_language(black_box(&[b"en;q=\"0.5\"".as_slice()])),
    0
  );
  assert_eq!(shim_accept_language(black_box(&[])), 0);
  assert_eq!(shim_accept_language(black_box(&[b"".as_slice()])), 0);
  assert_eq!(
    shim_accept_language(black_box(&[[0x65u8, 0x6e, 0x2d, 0xff].as_slice()])),
    0
  );
}

no_panic_shim! {
  /// Shim over `negotiation::accept_charset` — RFC 9110 §12.5.2's
  /// `Accept-Charset = #( ( token / "*" ) [ weight ] )`.
  ///
  /// It reaches the same enum arm `shim_accept_encoding` does, because the two
  /// fields' elements derive the same strings, and it is shimmed anyway: what
  /// this covers is the ENTRY POINT, and an entry point with no shim is an
  /// unproven leaf whatever it forwards to today.
  ///
  /// `cloned()` for the third adapter type, so this shim's instantiation of the
  /// walk is its own — see this file's `fn`-pointer section for the measurement
  /// behind one adapter per shim. Between the three, `Copied`, `Map` and
  /// `Cloned` are all covered.
  ///
  /// # Why this body is not `shim_accept_encoding`'s
  ///
  /// `is_wildcard` is folded into the answer here and nowhere else, and it is
  /// there to make this a DIFFERENT FUNCTION rather than for the coverage it
  /// also buys.
  ///
  /// The two entry points are one walk at one element rule, and `cloned()` and
  /// `copied()` over a `&&[u8]` lower to the same code — so with the same body
  /// the two shims were identical after optimization and the linker FOLDED
  /// them, leaving one symbol for two shims. `shim-check`'s artifact half is
  /// what caught it: it asks the linker which shims are defined, and
  /// `shim_accept_encoding` was not, so its proof was empty however green its
  /// own step looked. Identical code folding and a deleted call are the same
  /// silence in a symbol table, which is why that check reads the table rather
  /// than the source.
  ///
  /// So a shim over an entry point that is another entry point's twin needs a
  /// body that is not the twin's, and this is the cheapest such difference that
  /// also proves something: no other shim drives `is_wildcard`.
  ///
  /// Returns what it read, so a call whose result is dead cannot take the
  /// shim's body with it.
  fn shim_accept_charset(lines: &[&[u8]]) -> usize {
    let mut seen = 0usize;
    for item in accept_charset(lines.iter().cloned()) {
      let Ok(preference) = item else { break };
      seen = seen.wrapping_add(preference.name().map_or(0, str::len));
      seen = seen.wrapping_add(usize::from(preference.weight().thousandths()));
      seen = seen.wrapping_add(usize::from(preference.is_wildcard()));
    }
    seen
  }
}

#[test]
fn accept_charset_is_panic_free() {
  // RFC 9110 §12.5.2's own example, and the wildcard that section gives a
  // meaning of its own.
  assert_eq!(
    shim_accept_charset(black_box(&[b"iso-8859-5, unicode-1-1;q=0.8".as_slice()])),
    1821
  );
  // The wildcard counts one more here than its weight, which is this shim's
  // `is_wildcard` term and the reason its body is not `shim_accept_encoding`'s.
  assert_eq!(
    shim_accept_charset(black_box(&[b"*;q=0.5".as_slice()])),
    501
  );
  // The two characters §8.3.2's Note names, which `token` does not hold, and
  // the weight faults behind a name it does.
  assert_eq!(shim_accept_charset(black_box(&[b"a{b}".as_slice()])), 0);
  assert_eq!(
    shim_accept_charset(black_box(&[b"utf-8;q=1.5".as_slice()])),
    0
  );
  assert_eq!(shim_accept_charset(black_box(&[])), 0);
  assert_eq!(shim_accept_charset(black_box(&[b"".as_slice()])), 0);
  assert_eq!(
    shim_accept_charset(black_box(&[[0xffu8, 0x2c, 0x3b].as_slice()])),
    0
  );
}

no_panic_shim! {
  /// Shim over `negotiation::vary` — RFC 9110 §12.5.5's
  /// `Vary = #( "*" / field-name )`, which is the module's other walk: no
  /// `[ weight ]` bracket, and an element rule of its own.
  ///
  /// `copied()` rather than a fourth adapter type, and that is not the
  /// precaution this file's `fn`-pointer section describes being dropped. It is
  /// about two shims reaching ONE instantiation; `vary` is a different generic
  /// function from the walk `shim_accept_encoding` drives, so at the same
  /// adapter the two are still two instantiations and neither can empty the
  /// other.
  ///
  /// Returns what it read — a wildcard as one, a field name as its length — so
  /// a call whose result is dead cannot take the shim's body with it.
  fn shim_vary(lines: &[&[u8]]) -> usize {
    let mut seen = 0usize;
    for item in vary(lines.iter().copied()) {
      let Ok(member) = item else { break };
      seen = seen.wrapping_add(match member {
        VaryMember::Wildcard => 1,
        VaryMember::FieldName(name) => name.len(),
      });
    }
    seen
  }
}

#[test]
fn vary_is_panic_free() {
  // RFC 9110 §12.5.5's own example, and the wildcard as a member of a list.
  assert_eq!(
    shim_vary(black_box(&[b"accept-encoding, accept-language".as_slice()])),
    30
  );
  assert_eq!(
    shim_vary(black_box(&[b"*, accept-encoding".as_slice()])),
    16
  );
  // Spread over RFC 9110 §5.2's field lines, with the empty elements §5.6.1.2
  // skips.
  assert_eq!(
    shim_vary(black_box(&[b"*".as_slice(), b"", b",accept-encoding,"])),
    16
  );
  // The one fault this walk has, at a byte no `token` holds and at the `;`
  // that opens a weight in the other three fields and nothing here.
  assert_eq!(shim_vary(black_box(&[b"accept encoding".as_slice()])), 0);
  assert_eq!(
    shim_vary(black_box(&[b"accept-encoding;q=0.5".as_slice()])),
    0
  );
  assert_eq!(shim_vary(black_box(&[])), 0);
  assert_eq!(shim_vary(black_box(&[b"".as_slice()])), 0);
  assert_eq!(shim_vary(black_box(&[[0xffu8, 0x2c, 0x2a].as_slice()])), 0);
}

no_panic_shim! {
  /// Shim over `negotiation::encoding_acceptability` — RFC 9110 §12.5.3's three
  /// numbered rules plus the two sentences that close them, over the walk they
  /// are asked of.
  ///
  /// `copied()`, and this is a fourth instantiation rather than a repeat of
  /// `shim_accept_encoding`'s: the function under test wraps whatever it is
  /// given in an `Inspect` before handing it to the walk, so the walk beneath
  /// this shim is over `Inspect<Copied<..>>` where that one is over `Copied<..>`
  /// alone. One adapter type per shim still holds; the adapter is just not the
  /// one written at the call site.
  ///
  /// `direction` is an ARGUMENT and `black_box`ed at every call site, for the
  /// reason `shim_parameterised_list`'s `syntax` is: it selects between rule 1
  /// and the no-verdict answer at a `match` inside, and a constant would let
  /// LLVM fold the other arm away and prove nothing about it.
  ///
  /// Encodes the whole answer so no arm is folded away: a fault is 0, the
  /// default is 1, an unmentioned coding is 2, an unadvertised one is 3, and a
  /// weighed one is its thousandths past 4.
  fn shim_encoding_acceptability(
    direction: Direction,
    coding: Option<&[u8]>,
    lines: &[&[u8]],
  ) -> usize {
    match encoding_acceptability(direction, coding, lines.iter().copied()) {
      Err(_) => 0,
      Ok(Acceptability::AcceptableByDefault) => 1,
      Ok(Acceptability::Unmentioned) => 2,
      Ok(Acceptability::NotAdvertised) => 3,
      Ok(Acceptability::Weighed(weight)) => usize::from(weight.thousandths()).wrapping_add(4),
    }
  }
}

#[test]
fn encoding_acceptability_is_panic_free() {
  // Rule 1, which is about the field's presence and reaches no member at all.
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(Some(b"gzip".as_slice())),
      black_box(&[])
    ),
    1
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(None),
      black_box(&[])
    ),
    1
  );
  // RFC 9110 §12.5.3's own example, asked as a named coding, as `identity`, and
  // as a representation with no coding at all.
  let example: &[&[u8]] = &[b"gzip;q=1.0, identity; q=0.5, *;q=0"];
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(Some(b"gzip".as_slice())),
      black_box(example)
    ),
    1004
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(None),
      black_box(example)
    ),
    504
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(Some(b"br".as_slice())),
      black_box(example)
    ),
    4
  );
  // §12.4.3's unmentioned value, and rule 2's default behind a non-zero
  // wildcard that does not reach it.
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(Some(b"br".as_slice())),
      black_box(&[b"gzip".as_slice()])
    ),
    2
  );
  // A non-zero wildcard does NOT reach the no-coding state, so this is rule 2's
  // default and carries no weight; only `*;q=0` reaches it, and excludes.
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(None),
      black_box(&[b"*;q=0.5".as_slice()])
    ),
    1
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(None),
      black_box(&[b"*;q=0".as_slice()])
    ),
    4
  );
  // Rule 2's default, which needs a field naming neither `identity` nor `*`.
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(None),
      black_box(&[b"gzip".as_slice()])
    ),
    1
  );
  // And `identity` by name is the same state, over a field that does not name
  // it — the arm that used to answer `Unmentioned` here.
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(Some(b"identity".as_slice())),
      black_box(&[b"gzip".as_slice()])
    ),
    1
  );
  // The other `Direction` arm, so neither is folded away: a response with no
  // field at all is `NotAdvertised`, and a response with one is read exactly as
  // a request's is.
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Response),
      black_box(Some(b"gzip".as_slice())),
      black_box(&[])
    ),
    3
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Response),
      black_box(None),
      black_box(&[])
    ),
    3
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Response),
      black_box(None),
      black_box(example)
    ),
    504
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Response),
      black_box(Some(b"gzip".as_slice())),
      black_box(&[b"gzip;p=1".as_slice()])
    ),
    0
  );
  // The empty field, over RFC 9110 §5.2's lines, and the walk's own faults.
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(Some(b"gzip".as_slice())),
      black_box(&[b"".as_slice()])
    ),
    2
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(Some(b"gzip".as_slice())),
      black_box(&[b"gzip;q=1.0".as_slice(), b"", b"*;q=0"])
    ),
    1004
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(Some(b"gzip".as_slice())),
      black_box(&[b"gzip;p=1".as_slice()])
    ),
    0
  );
  assert_eq!(
    shim_encoding_acceptability(
      black_box(Direction::Request),
      black_box(Some([0xffu8].as_slice())),
      black_box(&[[0x67u8, 0x3b, 0x71, 0x3d, 0xff].as_slice()])
    ),
    0
  );
}

// ── RFC 2046 §5.1's multipart framer ─────────────────────────────────────────
//
// WHAT IS NOT PROVEN HERE, said where the coverage is claimed rather than left
// to be inferred from its absence:
//
// * **`Framer::new`, and the `[u8; 0]` instantiation of `feed` and `finish`
//   that its framer runs.** The one shim below instantiates `S` as `&mut [u8]`.
//   Each other `S` is a thin wrapper: its `feed` and `finish`
//   call its `as_mut` once and hand the slice to the same event code, which is
//   not generic, and `new` builds its state with the same constructor
//   `with_scratch` calls. A second instantiation would prove only that wrapper,
//   and `[u8; 0]`'s `as_mut` answers an empty slice.
// * **A caller's own `as_mut`.** A panic inside one is the caller's.
//
// What IS proven, beyond the entry points the shim names: both feeds. The
// feed is a flag the constructor sets, and the shim passes the BUILT framer
// through `black_box`, so the optimizer cannot fold away the branches of the
// feed its constructor did not pick: the contiguous feed's held-back suffix,
// its scan position and its head borrowed from the input are compiled into
// the one body beside the discontiguous feed's carry and scratch head.

/// What `shim_framer` adds up for one event: every byte a head's accessors
/// hand out, a `Data`'s length, and a tag for each other event.
fn digest(event: Result<Event<'_>, MultipartError>) -> usize {
  match event {
    Ok(Event::PartStart(head)) => {
      let mut seen = head.len().wrapping_add(usize::from(head.is_empty()));
      seen = seen.wrapping_add(head.header(b"content-disposition").map_or(0, <[u8]>::len));
      for line in head.fields() {
        seen = seen.wrapping_add(line.len());
      }
      seen
    }
    Ok(Event::Data(data)) => data.len(),
    Ok(Event::PartEnd) => 2,
    Ok(Event::End) => 3,
    Err(_) => 5,
  }
}

no_panic_shim! {
  /// Shim over `multipart::Framer` — `with_scratch`, `feed` over every input in
  /// turn, `finish`, and each head's `len`, `header` and `fields`.
  ///
  /// The framer is BUILT inside, from a boundary, a scratch and a `max_head`
  /// that each arrive opaque, so `with_scratch`'s check and its copy of the
  /// delimiter are proved over unknown input and over every scratch length.
  /// The built framer then goes through `black_box` itself before its first
  /// feed: see the section comment above for what that keeps compiled.
  ///
  /// The one instantiation is `S` as `&mut [u8]`, and it covers every `S`,
  /// because the event code a feed hands its slice to is not generic. It
  /// crosses no `&mut dyn`, which a shim cannot see through.
  ///
  /// Returns a digest of every event and every count, so nothing here is
  /// optimized out as unused.
  fn shim_framer(
    boundary: &[u8],
    scratch: &mut [u8],
    max_head: usize,
    inputs: &[&[u8]],
  ) -> usize {
    let Ok(framer) = Framer::with_scratch(boundary, scratch, max_head) else {
      return 0;
    };
    let mut framer = black_box(framer);
    let mut seen = 1usize;
    for input in inputs {
      let mut events = framer.feed(input);
      while let Some(event) = events.next() {
        seen = seen.wrapping_add(digest(event));
      }
      seen = seen.wrapping_add(events.consumed());
    }
    let mut end = framer.finish();
    while let Some(event) = end.next() {
      seen = seen.wrapping_add(digest(event));
    }
    seen.wrapping_add(end.consumed())
  }
}

#[test]
fn framer_is_panic_free() {
  let mut scratch = [0u8; 64];
  // A two-part body in three inputs: a head that runs past the first input's
  // end, and a close line whose prefix runs past the second's.
  let held: [&[u8]; 3] = [
    b"--B\r\nContent-Disposition: form-data; name=a\r",
    b"\n\r\nab\r\n--B\r\n\r\ncd\r\n-",
    b"-B--\r\n",
  ];
  assert!(
    shim_framer(
      black_box(b"B".as_slice()),
      black_box(&mut scratch[..]),
      black_box(64),
      black_box(&held)
    ) > 3
  );
  // A carry that proves to be content, in both of its forms: at a content
  // start, and behind a CRLF.
  let carried: [&[u8]; 4] = [b"--B\r\n\r\n-", b"-x\r\n-", b"y\r\n--B--", b" \t"];
  assert!(
    shim_framer(
      black_box(b"B".as_slice()),
      black_box(&mut scratch[..8]),
      black_box(8),
      black_box(&carried)
    ) > 3
  );
  // A head of exactly the bound, in a scratch of exactly the bound, with its
  // blank line split; and the same head one byte over a bound of 5.
  let bound: [&[u8]; 3] = [b"--SEP\r\nX: y\r\n", b"\r", b"\nz\r\n--SEP--\r\n"];
  assert!(
    shim_framer(
      black_box(b"SEP".as_slice()),
      black_box(&mut scratch[..6]),
      black_box(6),
      black_box(&bound)
    ) > 3
  );
  assert!(
    shim_framer(
      black_box(b"SEP".as_slice()),
      black_box(&mut scratch[..5]),
      black_box(5),
      black_box(&bound)
    ) > 0
  );
  // A line inside a part that begins with the dash-boundary and is no
  // delimiter, a head line that does, and a body that never ends.
  for body in [
    b"--B\r\n\r\na\r\n--B--JUNK".as_slice(),
    b"--B\r\n--B: x\r\n\r\n",
    b"preamble\r\n--B\r\nA: 1",
  ] {
    assert!(
      shim_framer(
        black_box(b"B".as_slice()),
        black_box(&mut scratch[..]),
        black_box(64),
        black_box(&[body])
      ) > 0
    );
  }
  // The 70-byte boundary, and no input at all.
  assert!(
    shim_framer(
      black_box(
        b"----=_Part_123_4567890.abc defghij(klm)nopq+rst,uvwxyz/ABC:DEFG=HIJ?'Z".as_slice()
      ),
      black_box(&mut scratch[..]),
      black_box(64),
      black_box(&[])
    ) > 0
  );
  // Refused at construction: a `max_head` longer than the scratch, and a
  // boundary that ends in a space.
  assert_eq!(
    shim_framer(
      black_box(b"B".as_slice()),
      black_box(&mut scratch[..8]),
      black_box(9),
      black_box(&held)
    ),
    0
  );
  assert_eq!(
    shim_framer(
      black_box(b"a ".as_slice()),
      black_box(&mut scratch[..]),
      black_box(64),
      black_box(&held)
    ),
    0
  );
}

// ── multipart/byteranges, read back ───────────────────────────────────────────
//
// WHAT IS NOT PROVEN HERE, said where the coverage is claimed rather than left
// to be inferred from its absence:
//
// * **A part's accessors beyond the ones the shim reads.** It reads the
//   content, the range's positions, whether a type is present and whether the
//   encoding is an identity. `top_level_type`, `is_octet_stream_fallback` and
//   the media type's own accessors only classify a value `next` has already
//   handed back.
//
// What IS proven, beyond `new` and `next`: everything `next` reaches. That is
// the framer's contiguous feed, the offsets each part is cut out of the body
// by, and the whole re-read of each head behind them, `read_part_headers` and
// the field parsers it calls. The reader is built inside the shim and then
// passed through `black_box`, so the state each call starts from is opaque to
// it.

no_panic_shim! {
  /// Shim over `range::multipart::ByteRangesReader` — `new`, then `next` up to
  /// the first answer that is not a part and one call more, with each part's
  /// content and fields read.
  ///
  /// The reader is BUILT inside, from a boundary and a body that each arrive
  /// opaque, and then goes through `black_box` itself: see the section comment
  /// above. Its offset arithmetic is what is new — each part is cut out of the
  /// body at offsets the framer's events give, and each head is read again out
  /// of the body at an offset worked back from them.
  ///
  /// Returns a digest of every answer, so nothing here is optimized out as
  /// unused.
  fn shim_byte_ranges_reader(boundary: &[u8], body: &[u8]) -> usize {
    let Ok(reader) = ByteRangesReader::new(boundary, body) else {
      return 0;
    };
    let mut reader = black_box(reader);
    let mut seen = 1usize;
    // Every part takes a delimiter line, so a body holds fewer parts than
    // bytes; the bound only keeps the loop finite on its face.
    for _ in 0..=body.len() {
      match reader.next() {
        Ok(Some(part)) => {
          let (first, last) = part.content_range().incl_range().unwrap_or((0, 0));
          seen = seen
            .wrapping_add(part.content().len())
            .wrapping_add(first as usize)
            .wrapping_add(last as usize)
            .wrapping_add(usize::from(part.content_type().is_some()))
            .wrapping_add(usize::from(part.content_transfer_encoding().is_identity()));
        }
        Ok(None) => {
          seen = seen.wrapping_add(2);
          break;
        }
        Err(_) => {
          seen = seen.wrapping_add(3);
          break;
        }
      }
    }
    // One call more, which gives the answer the last one ended on.
    seen.wrapping_add(match reader.next() {
      Ok(Some(_)) => 7,
      Ok(None) => 2,
      Err(_) => 3,
    })
  }
}

#[test]
fn byte_ranges_reader_is_panic_free() {
  // Two parts behind a preamble, with an epilogue behind the close line.
  let two_parts = b"preamble\r\n--SEP\r\nContent-Type: text/plain\r\n\
                    Content-Range: bytes 0-1/4\r\n\r\nab\r\n--SEP\r\n\
                    Content-Range: bytes 2-3/4\r\n\r\ncd\r\n--SEP--\r\nepilogue";
  assert!(
    shim_byte_ranges_reader(
      black_box(b"SEP".as_slice()),
      black_box(two_parts.as_slice())
    ) > 3
  );
  // A body that ends on its close line's padding, so the part comes back from
  // the framer's `finish`; and a part under an encoding that is no identity,
  // whose width is not tested.
  for body in [
    b"--SEP\r\nContent-Range: bytes 0-0/1\r\n\r\na\r\n--SEP-- \t".as_slice(),
    b"--SEP\r\nContent-Type: text/plain; charset=us-ascii (c)\r\n\
      Content-Transfer-Encoding: base64\r\nContent-Range: bytes 0-2/3\r\n\r\n\
      YWJj\r\n--SEP--\r\n",
  ] {
    assert!(shim_byte_ranges_reader(black_box(b"SEP".as_slice()), black_box(body)) > 3);
  }
  // A head with a line outside US-ASCII above a dash-boundary line; a head
  // fault above a fault in the content; a width that does not fit; a body with
  // no part; and a body that runs out inside a part.
  for body in [
    b"--SEP\r\nX-Note: caf\xc3\xa9\r\n--SEP: x\r\n\r\nab\r\n--SEP--\r\n".as_slice(),
    b"--SEP\r\nX-Note: caf\xc3\xa9\r\nContent-Range: bytes 0-1/2\r\n\r\nab\r\n--SEPX\r\n--SEP--\r\n",
    b"--SEP\r\nContent-Range: bytes 0-9/10\r\n\r\nabc\r\n--SEP--\r\n",
    b"--SEP--\r\n",
    b"--SEP\r\nContent-Range: bytes 0-1/2\r\n\r\nab",
  ] {
    assert!(shim_byte_ranges_reader(black_box(b"SEP".as_slice()), black_box(body)) > 0);
  }
  // The 70-byte boundary, over a body that holds none of it.
  assert!(
    shim_byte_ranges_reader(
      black_box(
        b"----=_Part_123_4567890.abc defghij(klm)nopq+rst,uvwxyz/ABC:DEFG=HIJ?'Z".as_slice()
      ),
      black_box(b"x".as_slice())
    ) > 0
  );
  // Refused at construction: a boundary that ends in a space.
  assert_eq!(
    shim_byte_ranges_reader(black_box(b"a ".as_slice()), black_box(two_parts.as_slice())),
    0
  );
}

// ── RFC 2045 §5.1's `Content-Type`, as a MIME body part has it ────────────────
//
// WHAT THE SHIM DOES NOT DRIVE, said where the coverage is claimed rather than
// left to be inferred: the parameters of the media type it gets back.
// `MediaType::params` is one match over the two grammars a media type can be
// spelled in, and its HTTP arm is the RFC 9110 §5.6.6 list walk that
// `shim_parameterised_list`, `shim_weight_for` and `shim_accept` already own.
// That walk is reached from those three and needs no fourth, so this one stops
// at what `mime_content_type` walks itself: the line-break refusal,
// `type "/" subtype`, and every parameter, which the function reads to the end
// before it answers. That is the whole of RFC 2045's walk, and none of it goes
// through the list walk.

no_panic_shim! {
  /// Shim over `media::mime_content_type` — the refusal of a CR or an LF in
  /// front of the walk, then RFC 2045 §5.1's `type "/" subtype` and every
  /// `parameter` behind it, under RFC 822's comments and `quoted-string`.
  ///
  /// The value arrives opaque, so both arms of every lexical test are compiled
  /// for real and each of the function's refusals survives to the link. Returns
  /// a digest of the answer, with `None` as zero, so nothing here is optimized
  /// out as unused.
  fn shim_mime_content_type(value: &[u8]) -> usize {
    match mime_content_type(value) {
      Some(media) => 1usize
        .wrapping_add(media.ty().len())
        .wrapping_add(media.subtype().len()),
      None => 0,
    }
  }
}

#[test]
fn mime_content_type_is_panic_free() {
  // Each answer is `1 + type + subtype`, so what is asserted is that the value
  // read, and as which two tokens: a comment between every pair of symbols, a
  // parameter in each of the two value forms, a `quoted-pair` of a DQUOTE and of
  // a backslash, a DEL inside a `quoted-string`, and a comment that nests and
  // holds an escaped paren.
  for (value, want) in [
    (b"text/plain".as_slice(), 10),
    (b"text / plain", 10),
    (b"(a) text (b) / (c) plain (d)", 10),
    (b"text/plain; charset=us-ascii (Plain text)", 10),
    (b"text/plain; charset = us-ascii", 10),
    (b"text/plain;charset=\"a \\\"b\\\\\"; x=y", 10),
    (b"text/plain;charset=\"a\x7fb\"", 10),
    (b"application/x-{foo}", 19),
    (b"text/plain (a (nested) \\) comment)", 10),
  ] {
    assert_eq!(shim_mime_content_type(black_box(value)), want, "{value:?}");
  }
  // And every kind of refusal the function makes: the line breaks it answers
  // before the walk, then a value that is no `content`, an `x-token` with no
  // tail, a `;` with nothing behind it, a parameter with no `=` or no value, a
  // byte outside RFC 822's `CHAR`, and a comment and a `quoted-string` that
  // never close.
  for value in [
    b"".as_slice(),
    b"text",
    b"text/",
    b"/plain",
    b"text/plain; x=\"a\nb\"",
    b"text/plain; x=\"a\\\rb\"",
    b"text/plain; x=\"a\\\nb\"",
    b"text/plain (a\nb)",
    b"text/plain;\r\n x=y",
    b"\rtext/plain",
    b"x-/plain",
    b"text/x-",
    b"text/plain;",
    b"text/plain; x",
    b"text/plain; x=",
    b"text/plain; x=\"a\x80b\"",
    b"text/plain; x=\"a",
    b"text/plain; x=\"a\\",
    b"text/plain (a",
    b"text/plain, text/html",
  ] {
    assert_eq!(shim_mime_content_type(black_box(value)), 0, "{value:?}");
  }
}

// ── RFC 9110 §9.2's method properties ─────────────────────────────────────────

no_panic_shim! {
  /// Shim over `method::is_safe` — RFC 9110 §9.2.1's table, the method token
  /// compared with `GET`, `HEAD`, `OPTIONS` and `TRACE`.
  ///
  /// The token arrives opaque, so each comparison is compiled for real rather
  /// than folded against a constant, and the answer is returned so the call
  /// cannot be dropped as dead.
  fn shim_is_safe(method: &str) -> bool {
    is_safe(method)
  }
}

no_panic_shim! {
  /// Shim over `method::is_idempotent` — RFC 9110 §9.2.2's table, the four
  /// safe methods with `PUT` and `DELETE`.
  fn shim_is_idempotent(method: &str) -> bool {
    is_idempotent(method)
  }
}

#[test]
fn method_properties_are_panic_free() {
  // The eight methods RFC 9110 defines against both tables, then the tokens
  // outside them: a defined method in another case, two extension methods, the
  // `*` RFC 9110 §18.2 reserves, the empty token, and a defined method one byte
  // short and one byte long, so both answers are reached at lengths that match
  // a defined method and at lengths that match none.
  for (method, safe, idempotent) in [
    ("GET", true, true),
    ("HEAD", true, true),
    ("OPTIONS", true, true),
    ("TRACE", true, true),
    ("PUT", false, true),
    ("DELETE", false, true),
    ("POST", false, false),
    ("CONNECT", false, false),
    ("get", false, false),
    ("PATCH", false, false),
    ("PROPFIND", false, false),
    ("*", false, false),
    ("", false, false),
    ("GE", false, false),
    ("GETS", false, false),
  ] {
    assert_eq!(shim_is_safe(black_box(method)), safe, "{method:?}");
    assert_eq!(
      shim_is_idempotent(black_box(method)),
      idempotent,
      "{method:?}"
    );
  }
}

// ── RFC 9110 §15.4's redirect rules ───────────────────────────────────────────

no_panic_shim! {
  /// Shim over `redirect::method_after` — the status picks the row, and the
  /// method token is compared with `GET`, `HEAD` and `POST`.
  fn shim_method_after(status: u16, method: &str) -> Option<NextMethod> {
    method_after(status, method)
  }
}

no_panic_shim! {
  /// Shim over `redirect::keeps_field` — the name against both lists, and its
  /// first bytes against `content-`.
  fn shim_keeps_field(name: &str, same_origin: bool, next: NextMethod) -> bool {
    keeps_field(name, same_origin, next)
  }
}

#[test]
fn redirect_rules_are_panic_free() {
  for (status, method, next) in [
    (301, "POST", Some(NextMethod::Get)),
    (302, "PUT", Some(NextMethod::Same)),
    (303, "PUT", Some(NextMethod::Get)),
    (303, "HEAD", Some(NextMethod::Same)),
    (307, "POST", Some(NextMethod::Same)),
    (200, "GET", None),
    (u16::MAX, "", None),
  ] {
    assert_eq!(
      shim_method_after(black_box(status), black_box(method)),
      next,
      "{status} {method:?}"
    );
  }

  // Names in both lists, at the prefix, one byte short of it, and none at all.
  for (name, same_origin, next, kept) in [
    ("Cookie", false, NextMethod::Same, false),
    ("Cookie", true, NextMethod::Get, true),
    ("Trailer", true, NextMethod::Get, false),
    ("Content-", true, NextMethod::Get, false),
    ("content", false, NextMethod::Get, true),
    ("", false, NextMethod::Get, true),
  ] {
    assert_eq!(
      shim_keeps_field(black_box(name), black_box(same_origin), black_box(next)),
      kept,
      "{name:?}"
    );
  }
}

// ── RFC 9110 §5.6.5's comment ─────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `grammar::comment_end` — the nesting walk: the depth counter and
  /// its bound, the lookahead behind each backslash, and the `ctext` table.
  ///
  /// The offset arrives opaque beside the value, so the opening check runs
  /// against an `at` the optimizer cannot see, one past the end included, and
  /// the whole answer is returned so neither arm of it can be dropped as dead.
  fn shim_comment_end(value: &[u8], at: usize) -> Result<usize, CommentError> {
    comment_end(value, at)
  }
}

#[test]
fn comment_end_is_panic_free() {
  // The bound, met and passed: `MAX_COMMENT_DEPTH` levels close, and the `(`
  // that would open one more is refused.
  let mut deep = [b')'; 2 * (MAX_COMMENT_DEPTH + 1)];
  deep[..MAX_COMMENT_DEPTH].fill(b'(');
  let mut deeper = [b')'; 2 * (MAX_COMMENT_DEPTH + 1)];
  deeper[..=MAX_COMMENT_DEPTH].fill(b'(');

  for (value, at, want) in [
    (&deep[..2 * MAX_COMMENT_DEPTH], 0, Ok(2 * MAX_COMMENT_DEPTH)),
    (&deeper[..], 0, Err(CommentError::TooDeep)),
    // Text of every kind, an escaped parenthesis inside a nested level, and
    // the bytes behind the comment, which it does not read.
    (b"(a (b\\)c) d) e".as_slice(), 0, Ok(12)),
    (b"x (\t\x80\\\xff\"y)", 2, Ok(10)),
    (b"()", 0, Ok(2)),
    // Every refusal: a backslash at the end, a level left open, a CTL bare and
    // behind a backslash, DEL, no `(` at all, and an offset past the value.
    (b"(a\\", 0, Err(CommentError::Unterminated)),
    (b"((a)", 0, Err(CommentError::Unterminated)),
    (b"(\x00)", 0, Err(CommentError::InvalidOctet)),
    (b"(\\\x01)", 0, Err(CommentError::InvalidOctet)),
    (b"(\x7f)", 0, Err(CommentError::InvalidOctet)),
    (b"a", 0, Err(CommentError::NotAComment)),
    (b"", 0, Err(CommentError::NotAComment)),
    (b"(a)", 3, Err(CommentError::NotAComment)),
    (b"(a)", usize::MAX, Err(CommentError::NotAComment)),
  ] {
    assert_eq!(
      shim_comment_end(black_box(value), black_box(at)),
      want,
      "{value:?} at {at}"
    );
  }
}

// ── RFC 9110 §14.3's `Accept-Ranges` ──────────────────────────────────────────

no_panic_shim! {
  /// Shim over `range::AcceptRanges` — the parse over the field's lines and the
  /// second walk `units` makes of them.
  ///
  /// Returns what both walks read, so neither can be dropped as dead: the two
  /// facts the accessors report, and the length of every unit.
  fn shim_accept_ranges(lines: &[&[u8]]) -> usize {
    match AcceptRanges::parse(lines.iter().copied()) {
      Ok(ranges) => {
        let mut seen =
          usize::from(ranges.accepts_bytes()) | (usize::from(ranges.names_none()) << 1);
        for unit in ranges.units() {
          seen = seen.wrapping_add(unit.len());
        }
        seen
      }
      Err(_) => 0,
    }
  }
}

#[test]
fn accept_ranges_is_panic_free() {
  for (lines, want) in [
    // RFC 9110 §14.3's two examples, then a list spread over lines with empty
    // elements, OWS and a unit neither accessor names.
    (&[b"bytes".as_slice()][..], 1 + 5),
    (&[b"none"], 2 + 4),
    (&[b" Bytes ,, ", b"", b"x,none"], 3 + 5 + 1 + 4),
    // Refused, and answered as nothing: a parameter, a byte no `tchar` is, and
    // no unit at all.
    (&[b"bytes;q=1"], 0),
    (&[b"bytes", b"n\x00ne"], 0),
    (&[b", ,"], 0),
    (&[], 0),
  ] {
    assert_eq!(shim_accept_ranges(black_box(lines)), want, "{lines:?}");
  }
}

// ── RFC 9110 §7.6.1's `Connection` ────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `forwarding::is_connection_specific` — the comparison of the name
  /// by its length, `TE`'s value, and the walk over the options of every
  /// `Connection` line.
  fn shim_is_connection_specific(
    side: MessageSide,
    name: &str,
    value: &[u8],
    connection: &[&[u8]],
  ) -> bool {
    is_connection_specific(side, name, value, connection.iter().copied())
  }
}

#[test]
fn is_connection_specific_is_panic_free() {
  for (side, name, value, connection, want) in [
    (
      MessageSide::Request,
      "te",
      b" trailers".as_slice(),
      &[b"te".as_slice()][..],
      false,
    ),
    (MessageSide::Response, "TE", b"trailers", &[], true),
    (MessageSide::Request, "Keep-Alive", b"", &[], true),
    (
      MessageSide::Request,
      "x-hop",
      b"1",
      &[b"close", b" ,X-Hop"],
      true,
    ),
    (MessageSide::Response, "x-end", b"1", &[b"close, ,"], false),
    (MessageSide::Response, "", b"", &[b""], false),
  ] {
    assert_eq!(
      shim_is_connection_specific(
        black_box(side),
        black_box(name),
        black_box(value),
        black_box(connection)
      ),
      want,
      "{side:?} {name}"
    );
  }
}

// ── RFC 9110 §7.6.2's `Max-Forwards` ──────────────────────────────────────────

no_panic_shim! {
  /// Shim over `forwarding::parse_max_forwards` — the digit test in front of a
  /// checked fold, which reads an overflow as a value rather than wrapping it.
  fn shim_parse_max_forwards(value: &[u8]) -> Result<MaxForwardsValue, MaxForwardsError> {
    parse_max_forwards(value)
  }
}

no_panic_shim! {
  /// Shim over `forwarding::MaxForwards::decide` — the method comparison, the
  /// checked decrement and the clamp, every argument opaque so no branch of the
  /// three is folded against a constant.
  fn shim_max_forwards_decide(
    method: &str,
    received: MaxForwardsValue,
    maximum: u64,
  ) -> MaxForwards {
    MaxForwards::decide(method, received, maximum)
  }
}

#[test]
fn max_forwards_is_panic_free() {
  for (value, want) in [
    (b"0".as_slice(), Ok(MaxForwardsValue::Count(0))),
    (b"007", Ok(MaxForwardsValue::Count(7))),
    (
      b"18446744073709551615",
      Ok(MaxForwardsValue::Count(u64::MAX)),
    ),
    (b"18446744073709551616", Ok(MaxForwardsValue::AboveU64)),
    (b"", Err(MaxForwardsError::NotDigits)),
    (b"1,2", Err(MaxForwardsError::NotDigits)),
  ] {
    assert_eq!(shim_parse_max_forwards(black_box(value)), want, "{value:?}");
  }
  for (method, received, maximum, want) in [
    (
      "TRACE",
      MaxForwardsValue::Count(0),
      10,
      MaxForwards::RespondAsFinal,
    ),
    (
      "OPTIONS",
      MaxForwardsValue::Count(0),
      10,
      MaxForwards::RespondAsFinal,
    ),
    (
      "GET",
      MaxForwardsValue::Count(0),
      10,
      MaxForwards::MayIgnore,
    ),
    (
      "TRACE",
      MaxForwardsValue::Count(3),
      10,
      MaxForwards::Forward(2),
    ),
    (
      "OPTIONS",
      MaxForwardsValue::Count(u64::MAX),
      10,
      MaxForwards::Forward(10),
    ),
    (
      "TRACE",
      MaxForwardsValue::Count(u64::MAX),
      u64::MAX,
      MaxForwards::Forward(u64::MAX - 1),
    ),
    (
      "TRACE",
      MaxForwardsValue::AboveU64,
      10,
      MaxForwards::Forward(10),
    ),
    (
      "GET",
      MaxForwardsValue::AboveU64,
      10,
      MaxForwards::MayIgnore,
    ),
  ] {
    assert_eq!(
      shim_max_forwards_decide(black_box(method), black_box(received), black_box(maximum)),
      want,
      "{method} {received:?} {maximum}"
    );
  }
}

// ── RFC 9110 §7.6.3's `Via` ───────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `forwarding::via` — the member walk across the field's lines,
  /// the two halves of the protocol, the `received-by` and its port, and the
  /// comment read to its close by `grammar::comment_end`.
  ///
  /// Returns the length of every part it was handed, so no part of the walk
  /// can be dropped as dead, and stops at the first fault the walk reports.
  fn shim_via(lines: &[&[u8]]) -> usize {
    let mut seen = 0usize;
    for member in via(lines.iter().copied()) {
      let Ok(member) = member else { break };
      seen = seen.wrapping_add(member.protocol_name().map_or(0, str::len));
      seen = seen.wrapping_add(member.protocol_version().len());
      seen = seen.wrapping_add(member.pseudonym().len());
      seen = seen.wrapping_add(member.port().map_or(0, str::len));
      seen = seen.wrapping_add(member.comment().map_or(0, <[u8]>::len));
    }
    seen
  }
}

#[test]
fn via_is_panic_free() {
  for (lines, want) in [
    // RFC 9110 §7.6.3's first example, then every part a member may write, a
    // comment holding a nested level, an escape and a comma, and members on
    // several lines with empty elements between them.
    (
      &[b"1.0 fred, 1.1 p.example.net".as_slice()][..],
      3 + 4 + 3 + 13,
    ),
    (
      &[b"HTTP/1.1 proxy:8080 (a (b) c\\), d)"],
      4 + 3 + 5 + 4 + 14,
    ),
    (&[b" , 1.0 a", b"", b"2 b ,"], 3 + 1 + 1 + 1),
    // Refused at the first member, so nothing is read: no received-by, an
    // IPv6 literal, a comment left open on the last line and one left open
    // where another line follows.
    (&[b"1.1"], 0),
    (&[b"1.1 [::1]"], 0),
    (&[b"1.1 fred (a"], 0),
    (&[b"1.1 fred (a", b"b)"], 0),
    (&[], 0),
  ] {
    assert_eq!(shim_via(black_box(lines)), want, "{lines:?}");
  }
}

// ── RFC 7838 §3's `Alt-Svc` ───────────────────────────────────────────────────

no_panic_shim! {
  /// Shim over `alt_svc::alt_svc` — the member walk across the field's lines,
  /// `clear`, quoted-authority unescaping and port parsing, `ma` saturation,
  /// `persist=1`, unknown quoted parameters, and `Alternative::is_at`.
  fn shim_alt_svc(lines: &[&[u8]], host: &str) -> usize {
    let mut seen = 0usize;
    for member in alt_svc(lines.iter().copied()) {
      match member {
        Ok(AltSvc::Clear) => seen = seen.wrapping_add(1),
        Ok(AltSvc::Service(alt)) => {
          seen = seen
            .wrapping_add(alt.protocol().len())
            .wrapping_add(usize::from(alt.is_at(host)))
            .wrapping_add(usize::from(alt.port()))
            .wrapping_add(alt.max_age() as usize)
            .wrapping_add(usize::from(alt.persist()));
        }
        Err(_) => break,
      }
    }
    seen
  }
}

#[test]
fn alt_svc_is_panic_free() {
  assert!(
    shim_alt_svc(
      black_box(
        &[
          b"h3=\":443\"; ma=3600; persist=1, h2=\"alt.example.com:8000\"; x=\"a, b\"".as_slice(),
          b"h3=\"\\[2001\\:db8\\:\\:1\\]\\:8443\"; ma=999999999999999999999999, clear",
        ][..]
      ),
      black_box("2001:db8::1"),
    ) > 0
  );
  for lines in [
    &[b"Clear".as_slice()][..],
    &[b"h3=\":0\""],
    &[b"h3=\":65536\""],
    &[b"h3=\"[::1\""],
    &[b"h3=\":443\"; ma=bad"],
    &[b"h3=\":443"],
    &[b"h3=\":443\x00\""],
    &[],
  ] {
    assert_eq!(
      shim_alt_svc(black_box(lines), black_box("example.com")),
      0,
      "{lines:?}"
    );
  }
}

// ── RFC 9110 §10.1.4's `TE`, as a sender writes it ────────────────────────────

no_panic_shim! {
  /// Shim over `te::SenderTe` — every line pushed through the sender's walk:
  /// the member loop and its separator, `trailers`'s own check, the parameter
  /// loop with its whitespace test around each `=`, the weight read by
  /// `media::parse_qvalue`, and a quoted value resumed across the §5.2 join.
  ///
  /// Folds the three answers into one small integer — the fault in the low
  /// bits, `stray_comma` and `names_chunked` above them — so none of the three
  /// can be dropped as dead.
  fn shim_sender_te(lines: &[&[u8]]) -> u8 {
    let mut te = SenderTe::new();
    for line in lines {
      te.push(line);
    }
    let fault = match te.fault() {
      None => 0,
      Some(TeError::Malformed) => 1,
      Some(TeError::BadWhitespace) => 2,
      Some(TeError::TrailersNotBare) => 3,
      Some(TeError::NotAQvalue) => 4,
      Some(TeError::WeightNotLast) => 5,
      // `#[non_exhaustive]`: a fault this file has not been taught yet.
      Some(_) => 6,
    };
    fault | (u8::from(te.stray_comma()) << 3) | (u8::from(te.names_chunked()) << 4)
  }
}

#[test]
fn sender_te_is_panic_free() {
  for (lines, want) in [
    // What a sender may write: RFC 9112 §7.4's example, a weight in either
    // case, a coding named `chunked`, and a quoted value across the join — an
    // escape left pending at the line's end among them.
    (&[b"trailers, deflate;q=0.5".as_slice()][..], 0),
    (&[b"gzip;level=1;Q=1.000"], 0),
    (&[b"chunked;q=1"], 16),
    (&[b"gzip;p=\"a", b"b\";q=0.5", b"chunked"], 16),
    (&[b"gzip;p=\"a\\", b"\""], 0),
    // The empty value, no line at all, and the empty elements a sender may
    // not write.
    (&[b""], 0),
    (&[], 0),
    (&[b"gzip,"], 8),
    (&[b"", b""], 8),
    // Every fault, each with its own number.
    (&[b"@"], 1),
    (&[b"gzip;p=\"a"], 1),
    (&[b"x;p ="], 1),
    (&[b"example;mode = fast"], 2),
    (&[b"example;mode= fast"], 2),
    (&[b"trailers;x=y"], 3),
    (&[b"deflate;q=0.1234"], 4),
    (&[b"deflate;q=\"0.5\""], 4),
    (&[b"deflate;q=0.5;level=1"], 5),
  ] {
    assert_eq!(shim_sender_te(black_box(lines)), want, "{lines:?}");
  }
}

// ── Field-value validator (SWAR / memspan) ────────────────────────────────────

no_panic_shim! {
  /// Shim over `grammar::validate_field_value` — RFC 9110 §5.5 field-content
  /// validation over short (< 16 B) and SIMD-width (>= 16/32/64 B) inputs.
  fn shim_validate_field_value(v: &[u8]) -> Result<(), usize> {
    validate_field_value(v)
  }
}

#[test]
fn validate_field_value_is_panic_free() {
  assert_eq!(shim_validate_field_value(black_box(b"".as_slice())), Ok(()));
  assert_eq!(
    shim_validate_field_value(black_box(b"a b\tc\x80\xff".as_slice())),
    Ok(())
  );
  assert_eq!(
    shim_validate_field_value(black_box(
      b"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\t \x80\xff".as_slice()
    )),
    Ok(())
  );
  assert_eq!(
    shim_validate_field_value(black_box(b"bad\rvalue".as_slice())),
    Err(3)
  );
  assert_eq!(
    shim_validate_field_value(black_box(
      b"0123456789abcdef0123456789abcdef0123456789abcdef\x7Ftail".as_slice()
    )),
    Err(48)
  );
}

// ── Delegated request-target validators (uri-proto) ───────────────────────────

no_panic_shim! {
  /// Shim over `grammar::is_valid_authority` — RFC 9110 §7.2 `Host` /
  /// RFC 9112 §3.2.3 authority-form validation delegated to
  /// `uri_proto::validate::host_port`.
  fn shim_is_valid_authority(s: &str) -> bool {
    is_valid_authority(s)
  }
}

no_panic_shim! {
  /// Shim over `grammar::is_valid_path_and_query` — RFC 9112 §3.2.1
  /// origin-form target validation delegated to
  /// `uri_proto::validate::origin_form`.
  fn shim_is_valid_path_and_query(s: &str) -> bool {
    is_valid_path_and_query(s)
  }
}

no_panic_shim! {
  /// Shim over `grammar::is_valid_query` — RFC 3986 §3.4 bare query
  /// validation delegated to `uri_proto::validate::query`.
  fn shim_is_valid_query(s: &str) -> bool {
    is_valid_query(s)
  }
}

#[test]
fn target_validators_are_panic_free() {
  // Authority: IPv6, IPvFuture, pct-encoded, ported, and empty-port inputs.
  for s in [
    "[::1]:8080",
    "[2001:db8::1]",
    "[::ffff:192.0.2.128]:443",
    "[v1.fe80::a]",
    "[v1.a]:80",
    "ex%41mple.com",
    "ex%4a%4A.com:443",
    "example.com:443",
    "127.0.0.1:8080",
    "h:",
  ] {
    assert!(shim_is_valid_authority(black_box(s)), "{s}");
  }
  for s in [
    "",
    ":80",
    "bad host",
    "user@host",
    "ex%4z.com",
    "ex%4:443",
    "[v1.%41]",
    "[::1]:%38%30",
    "[::1/p",
    "[::1]x",
    "h:8a",
  ] {
    assert!(!shim_is_valid_authority(black_box(s)), "{s}");
  }

  // Origin-form path-and-query: ported, pct-encoded, colon-bearing, and refused.
  for s in [
    "/chat?x=1",
    "/a:b@c;d=e",
    "/v1/orders?client_order_id=bot%3Aord-1&instrument=BTC%2FUSDC",
    "/?",
  ] {
    assert!(shim_is_valid_path_and_query(black_box(s)), "{s}");
  }
  for s in ["", "a?b", "/sp ace", "/a#b", "/a?b#c", "/%4", "/a?%ZZ"] {
    assert!(!shim_is_valid_path_and_query(black_box(s)), "{s}");
  }

  // Bare query: ported, pct-encoded, empty, and refused inputs.
  for s in [
    "",
    "a?b/c",
    "client_order_id=bot%3Aord-1&instrument=BTC%2FUSDC",
    "a=b&c=d",
  ] {
    assert!(shim_is_valid_query(black_box(s)), "{s}");
  }
  for s in ["a#", "a b", "a%4", "a%ZZ", "[::1]:80"] {
    assert!(!shim_is_valid_query(black_box(s)), "{s}");
  }
}

// ── RFC 9218 priority parser and formatter ───────────────────────────────────

no_panic_shim! {
  /// Shim over `priority::Priority::parse`, `priority::Priority::parse_lenient`,
  /// `priority::PriorityOverride::parse`, and `priority::PriorityOverride::parse_lenient`
  /// — the RFC 8941 Structured Field Dictionary reader for RFC 9218 priority.
  fn shim_priority_parse(input: &[u8]) -> u8 {
    let lenient = Priority::parse_lenient(input);
    let ov = PriorityOverride::parse_lenient(input);
    let merged = lenient.apply_override(ov);
    match Priority::parse(input) {
      Ok(p) => p.urgency().wrapping_shl(1) | u8::from(p.incremental()),
      Err(_) => merged.urgency(),
    }
  }
}

no_panic_shim! {
  /// Shim over `priority::Priority::new`, `priority::Priority::format_into`,
  /// `priority::PriorityOverride::new`, and `priority::PriorityOverride::format_into`
  /// — canonical zero-allocation RFC 9218 priority encoding.
  fn shim_priority_format(
    urgency: Option<u8>,
    incremental: Option<bool>,
    out: &mut [u8],
  ) -> usize {
    let ov_len = match PriorityOverride::new(urgency, incremental) {
      Ok(ov) => ov.format_into(out).unwrap_or(0),
      Err(_) => 0,
    };
    let req_len = match Priority::new(urgency.unwrap_or(3), incremental.unwrap_or(false)) {
      Ok(p) => p.format_into(out).unwrap_or(0),
      Err(_) => 0,
    };
    ov_len.wrapping_add(req_len)
  }
}

#[test]
fn priority_is_panic_free() {
  for input in [
    b"".as_slice(),
    b"u=0, i",
    b"u=3, i=?0",
    b"u=7, i=?0",
    b"u=1;p=\"a\\\\b\", x=(1 :YWJj: tok -12.345), i",
    b"u=9, u=2, i=1, i=?1",
    b"u=1,",
    b"u=\"unterminated",
    b"\xff",
  ] {
    assert!(shim_priority_parse(black_box(input)) <= 15);
  }

  let mut buf = [0u8; MAX_OVERRIDE_ENCODED_LEN];
  assert_eq!(
    shim_priority_format(
      black_box(Some(0)),
      black_box(Some(true)),
      black_box(&mut buf[..])
    ),
    12
  );
  assert_eq!(
    shim_priority_format(
      black_box(Some(3)),
      black_box(Some(false)),
      black_box(&mut buf[..])
    ),
    9
  );
  assert_eq!(
    shim_priority_format(black_box(None), black_box(None), black_box(&mut buf[..])),
    0
  );
  assert_eq!(
    shim_priority_format(
      black_box(Some(8)),
      black_box(Some(true)),
      black_box(&mut buf[..])
    ),
    0
  );
  let mut tiny = [0u8; MAX_ENCODED_LEN - 4];
  assert_eq!(
    shim_priority_format(
      black_box(Some(1)),
      black_box(Some(true)),
      black_box(&mut tiny[..])
    ),
    0
  );
}

// ── Content-Encoding planning and pure-Rust decompression leaves ──────────────
//
// `Decompressor::{feed, finish}` is deliberately excluded from the link-time
// `no-panic` contract because it delegates DEFLATE inflation to `miniz_oxide`,
// which is not panic-free (matching `websocket-proto/tests/no_panic.rs`). Every
// pure-Rust leaf written in `http-semantics::coding` — `Content-Encoding`
// parsing, `ResponseCodingPlan::plan`, slicing-by-4 IEEE CRC-32, incremental
// RFC 1952 gzip header and trailer parsing, RFC 1950 zlib header validation,
// and decompression-bomb limit arithmetic — is link-proved below.

no_panic_shim! {
  /// Shim over `coding::parse_content_encoding` — RFC 9110 §8.4 field parsing,
  /// case-insensitive normalization, stack cap enforcement, and decode-order
  /// reversal.
  fn shim_parse_content_encoding(lines: &[&[u8]], max_stack: usize) -> usize {
    match parse_content_encoding(lines.iter().copied(), max_stack) {
      Ok(stack) => {
        let mut acc = stack.len();
        for &coding in stack.decode_order() {
          acc = acc.wrapping_add(coding.as_str().len());
        }
        acc
      }
      Err(_) => 0,
    }
  }
}

no_panic_shim! {
  /// Shim over `coding::ResponseCodingPlan::plan` — RFC 9110 bodyless
  /// response (`HEAD`, `2xx` to `CONNECT`, `1xx`, `204`, `304`), `206` range
  /// policy, and `Content-Encoding` planning against `DecompressLimits`.
  fn shim_response_coding_plan(
    method: &str,
    status: u16,
    lines: &[&[u8]],
    policy: PartialContentPolicy,
    max_stack: usize,
  ) -> u8 {
    let limits = DecompressLimits::new().with_max_coding_stack(max_stack);
    match ResponseCodingPlan::plan(method, status, lines.iter().copied(), policy, &limits) {
      Ok(plan) => {
        let base = match plan.action() {
          ResponseAction::NoBody => 1u8,
          ResponseAction::PassThrough => 2,
          ResponseAction::PreservePartialEncoded => 3,
          ResponseAction::Decode(stack) => 4u8.saturating_add(u8::try_from(stack.len()).unwrap_or(0)),
          _ => 0,
        };
        base
          | (u8::from(plan.should_strip_content_length()) << 5)
          | (u8::from(plan.should_strip_content_encoding()) << 6)
          | (u8::from(plan.wire_length_is_coded()) << 7)
      }
      Err(_) => 0,
    }
  }
}

no_panic_shim! {
  /// Shim over `coding::crc32::Crc32::update` — slicing-by-4 IEEE CRC-32 across
  /// arbitrary chunk alignments.
  fn shim_crc32_digest(chunks: &[&[u8]]) -> u32 {
    crc32_digest(chunks)
  }
}

no_panic_shim! {
  /// Shim over `coding::gzip::GzipHeaderParser::feed` — RFC 1952 fixed and
  /// optional header parsing (`FEXTRA`, `FNAME`, `FCOMMENT`, `FHCRC`) with
  /// header size cap enforcement.
  fn shim_gzip_header_parse(chunks: &[&[u8]], max_header_bytes: usize) -> usize {
    gzip_header_parse(chunks, max_header_bytes)
  }
}

no_panic_shim! {
  /// Shim over `coding::gzip::GzipTrailerParser::feed` — RFC 1952 8-byte
  /// `CRC32` + `ISIZE` trailer parser and verifier.
  fn shim_gzip_trailer_parse(
    chunks: &[&[u8]],
    expected_crc32: u32,
    expected_isize: u32,
  ) -> usize {
    gzip_trailer_parse(chunks, expected_crc32, expected_isize)
  }
}

no_panic_shim! {
  /// Shim over `coding::zlib::is_valid_zlib_header` — RFC 1950 `CMF`/`FLG`
  /// validation.
  fn shim_is_valid_zlib_header(cmf: u8, flg: u8) -> bool {
    is_valid_zlib_header(cmf, flg)
  }
}

no_panic_shim! {
  /// Shim over `coding::zlib::Adler32::update` — RFC 1950 §2.2 Adler-32
  /// checksum across arbitrary chunk boundaries.
  fn shim_adler32_digest(chunks: &[&[u8]]) -> u32 {
    adler32_digest(chunks)
  }
}

no_panic_shim! {
  /// Shim over `coding::zlib::ZlibTrailerParser::feed` — RFC 1950 4-byte
  /// big-endian `ADLER32` trailer parser and verifier.
  fn shim_zlib_trailer_parse(chunks: &[&[u8]], expected_adler32: u32) -> usize {
    zlib_trailer_parse(chunks, expected_adler32)
  }
}

no_panic_shim! {
  /// Shim over `DecompressLimits::{earned_output_allowance,
  /// remaining_input_allowance}` and `check_output_limits` /
  /// `check_input_limit` — output-cap, expansion-ratio, and input-to-output
  /// bound arithmetic.
  fn shim_check_decompress_limits(
    max_output: u64,
    max_ratio: Option<NonZeroU32>,
    ratio_floor: u64,
    max_header: usize,
    total_input: u64,
    payload_input: u64,
    total_output: u64,
  ) -> usize {
    let limits = DecompressLimits::new()
      .with_max_output_bytes(max_output)
      .with_max_expansion_ratio(max_ratio)
      .with_ratio_floor_bytes(ratio_floor)
      .with_max_header_bytes(max_header);
    check_decompress_limits(&limits, total_input, payload_input, total_output)
  }
}

#[test]
fn coding_leaves_are_panic_free() {
  // Content-Encoding parsing: single, stacked, x-gzip, identity, repeated lines,
  // unknown coding, invalid token, and stack cap overflow.
  assert!(
    shim_parse_content_encoding(
      black_box(&[b"gzip, deflate".as_slice()][..]),
      black_box(5usize),
    ) > 0
  );
  assert!(
    shim_parse_content_encoding(
      black_box(&[b"X-GZIP".as_slice(), b"identity"][..]),
      black_box(5usize),
    ) > 0
  );
  assert_eq!(
    shim_parse_content_encoding(black_box(&[b"br".as_slice()][..]), black_box(5usize)),
    0
  );
  assert_eq!(
    shim_parse_content_encoding(black_box(&[b"bad@tok".as_slice()][..]), black_box(5usize)),
    0
  );
  assert_eq!(
    shim_parse_content_encoding(
      black_box(&[b"gzip, deflate, gzip".as_slice()][..]),
      black_box(2usize),
    ),
    0
  );

  // ResponseCodingPlan: HEAD, CONNECT 2xx/407, 100, 204, 205 (not bodyless),
  // 304, 206 both policies (including unknown codings and deep stacks under
  // PreserveEncoded), 200 pass-through and decode, and error paths.
  assert_eq!(
    shim_response_coding_plan(
      black_box("HEAD"),
      black_box(200u16),
      black_box(&[b"gzip".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    1 | 128
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("HEAD"),
      black_box(200u16),
      black_box(&[b"identity".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    1
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("HEAD"),
      black_box(200u16),
      black_box(&[b"bad@tok".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    1
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("CONNECT"),
      black_box(200u16),
      black_box(&[b"br".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    1 | 128
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("CONNECT"),
      black_box(407u16),
      black_box(&[b"gzip".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    5 | 32 | 64 | 128
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("GET"),
      black_box(204u16),
      black_box(&[b"gzip".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    1 | 128
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("GET"),
      black_box(205u16),
      black_box(&[b"gzip".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    5 | 32 | 64 | 128
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("GET"),
      black_box(304u16),
      black_box(&[b"gzip".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    1 | 128
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("GET"),
      black_box(206u16),
      black_box(&[b"br".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    3 | 128
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("GET"),
      black_box(206u16),
      black_box(&[b"gzip, br, zstd, deflate, compress, gzip".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    3 | 128
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("GET"),
      black_box(206u16),
      black_box(&[b"bad@tok".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    0
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("GET"),
      black_box(206u16),
      black_box(&[b"gzip".as_slice()][..]),
      black_box(PartialContentPolicy::Decode),
      black_box(1usize),
    ),
    5 | 32 | 64 | 128
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("GET"),
      black_box(200u16),
      black_box(&[b"identity".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    2
  );
  assert_eq!(
    shim_response_coding_plan(
      black_box("GET"),
      black_box(200u16),
      black_box(&[b"br".as_slice()][..]),
      black_box(PartialContentPolicy::PreserveEncoded),
      black_box(1usize),
    ),
    0
  );

  // Slicing-by-4 IEEE CRC-32 across standard vector and unaligned chunks.
  assert_eq!(
    shim_crc32_digest(black_box(&[b"123456789".as_slice()][..])),
    0xCBF4_3926
  );
  assert_eq!(
    shim_crc32_digest(black_box(&[b"12".as_slice(), b"345", b"6789"][..])),
    0xCBF4_3926
  );
  let empty_chunks: &[&[u8]] = &[];
  assert_eq!(shim_crc32_digest(black_box(empty_chunks)), 0);

  // Gzip header parser: minimal, optional fields + FHCRC, invalid magic, cap hit.
  let minimal_hdr: &[u8] = &[0x1F, 0x8B, 0x08, 0x00, 0, 0, 0, 0, 0, 0xFF];
  assert_eq!(
    shim_gzip_header_parse(black_box(&[minimal_hdr][..]), black_box(64usize)),
    10
  );
  let opt_hdr: &[u8] = &[
    0x1F, 0x8B, 0x08, 0x1C, 0, 0, 0, 0, 0, 0xFF, 2, 0, b'a', b'b', b'f', 0, b'c', 0,
  ];
  assert_eq!(
    shim_gzip_header_parse(
      black_box(&[&opt_hdr[..5], &opt_hdr[5..12], &opt_hdr[12..]][..]),
      black_box(64usize),
    ),
    opt_hdr.len()
  );
  assert_eq!(
    shim_gzip_header_parse(black_box(&[opt_hdr][..]), black_box(12usize)),
    0
  );
  assert_eq!(
    shim_gzip_header_parse(black_box(&[b"not-gzip".as_slice()][..]), black_box(64usize)),
    0
  );

  // Gzip trailer parser: valid split across chunks, bad CRC32, bad ISIZE.
  let trailer: &[u8] = &[0x26, 0x39, 0xF4, 0xCB, 0x09, 0x00, 0x00, 0x00];
  assert_eq!(
    shim_gzip_trailer_parse(
      black_box(&[&trailer[..3], &trailer[3..]][..]),
      black_box(0xCBF4_3926u32),
      black_box(9u32),
    ),
    8
  );
  assert_eq!(
    shim_gzip_trailer_parse(
      black_box(&[trailer][..]),
      black_box(0xDEAD_BEEFu32),
      black_box(9u32),
    ),
    0
  );
  assert_eq!(
    shim_gzip_trailer_parse(
      black_box(&[trailer][..]),
      black_box(0xCBF4_3926u32),
      black_box(10u32),
    ),
    0
  );

  // RFC 1950 zlib header validation, Adler-32 digest, and 4-byte trailer parser.
  assert!(shim_is_valid_zlib_header(
    black_box(0x78u8),
    black_box(0x9Cu8)
  ));
  assert!(!shim_is_valid_zlib_header(
    black_box(0x78u8),
    black_box(0xBBu8)
  ));
  assert!(!shim_is_valid_zlib_header(
    black_box(0x03u8),
    black_box(0x00u8)
  ));
  assert!(!shim_is_valid_zlib_header(
    black_box(0x88u8),
    black_box(0x09u8)
  ));

  assert_eq!(
    shim_adler32_digest(black_box(&[b"Wikipedia".as_slice()][..])),
    0x11E6_0398
  );
  assert_eq!(
    shim_adler32_digest(black_box(&[b"123".as_slice(), b"456789"][..])),
    0x091E_01DE
  );
  assert_eq!(shim_adler32_digest(black_box(empty_chunks)), 1);

  let ztrailer: &[u8] = &[0x11, 0xE6, 0x03, 0x98];
  assert_eq!(
    shim_zlib_trailer_parse(
      black_box(&[&ztrailer[..2], &ztrailer[2..]][..]),
      black_box(0x11E6_0398u32),
    ),
    4
  );
  assert_eq!(
    shim_zlib_trailer_parse(black_box(&[ztrailer][..]), black_box(0xDEAD_BEEFu32)),
    0
  );

  // Bomb limit arithmetic across normal, exact boundary, overflow, input-limit,
  // and disabled ratio.
  assert!(
    shim_check_decompress_limits(
      black_box(1024u64),
      black_box(NonZeroU32::new(100)),
      black_box(64u64),
      black_box(65_536usize),
      black_box(10u64),
      black_box(10u64),
      black_box(500u64),
    ) > 0
  );
  assert_eq!(
    shim_check_decompress_limits(
      black_box(1024u64),
      black_box(NonZeroU32::new(100)),
      black_box(64u64),
      black_box(65_536usize),
      black_box(10u64),
      black_box(10u64),
      black_box(1025u64),
    ),
    0
  );
  assert_eq!(
    shim_check_decompress_limits(
      black_box(10_000u64),
      black_box(NonZeroU32::new(10)),
      black_box(64u64),
      black_box(65_536usize),
      black_box(10u64),
      black_box(10u64),
      black_box(200u64),
    ),
    0
  );
  assert_eq!(
    shim_check_decompress_limits(
      black_box(10_000u64),
      black_box(None),
      black_box(64u64),
      black_box(1024usize),
      black_box(66_561u64),
      black_box(66_561u64),
      black_box(0u64),
    ),
    0
  );
  assert_eq!(
    shim_check_decompress_limits(
      black_box(u64::MAX),
      black_box(None),
      black_box(0u64),
      black_box(usize::MAX),
      black_box(u64::MAX),
      black_box(0u64),
      black_box(u64::MAX),
    ),
    0
  );
  assert_eq!(
    shim_check_decompress_limits(
      black_box(u64::MAX),
      black_box(None),
      black_box(0u64),
      black_box(0usize),
      black_box(0u64),
      black_box(0u64),
      black_box(u64::MAX - 1),
    ),
    1
  );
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
