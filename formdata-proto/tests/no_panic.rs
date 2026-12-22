//! Link-time panic-freedom verification for this crate's reader.
//!
//! The crate's panic-freedom is a *production* guarantee enforced statically by
//! the clippy lint wall (`unwrap_used`, `indexing_slicing`,
//! `arithmetic_side_effects`, …) in `lib.rs`. That wall is necessary but not
//! sufficient: a lint-clean expression can still lower to a panicking branch
//! (slice bounds the optimizer cannot prove away, `core` intrinsics). This test
//! adds the *sufficient* half. It wraps the reader in `no_panic::no_panic` shims
//! and a `#[test]` that calls each, so that building the test binary in
//! **release** forces the linker to materialize their code. If a shim contains
//! a reachable panic, the link fails with a `no-panic` error naming the symbol.
//!
//! # What is proved
//!
//! Two shims, each over a whole reader that is BUILT inside the shim, from
//! input that arrives opaque, and then driven through every event it yields:
//!
//! * `shim_form_data_contiguous` builds with `FormData::from_content_type`,
//!   which is the contiguous feed's constructor and the only one this file
//!   reaches `media_type`, `read_boundary` and `ParamValue::unescape_into`
//!   through. It feeds each input, drains the cursor to `None`, drops it, and
//!   calls `finish` for a cursor of its own.
//! * `shim_form_data_scratch` builds with
//!   `FormData::from_boundary_with_scratch`, which is the discontiguous feed's
//!   constructor, with `S` set to `&mut [u8]`, and does the same. It then gives
//!   the scratch back with `into_scratch`.
//!
//! Behind those entry points, both reach everything `Events::next` does: the
//! reader's latch and its two counters, the framer's feeds, the interpretation
//! of each part head, the `Content-Disposition` scanner, and the RFC 2045
//! `Content-Type` reader. Each part's `name` and `filename` are read out
//! through `DispositionValue::raw`, `form`, `decoded` and `decode_into`. The
//! value is one a parse reached, because the type has no constructor of its
//! own. The `Content-Type` is read in each of its three states, and the
//! `Content-Transfer-Encoding` present or absent.
//!
//! # The built reader goes through `black_box`
//!
//! The feed kind is a flag the constructor sets, and the same `feed` and
//! `finish` run for both kinds. A shim that fed the reader it had just built
//! would let the optimizer see which constructor ran, and fold away the branches
//! of the other feed: the contiguous feed's held-back suffix, its scan position
//! and its head borrowed from the input, or the discontiguous feed's carry and
//! its scratch head. Passing the BUILT reader through `black_box` keeps both
//! compiled into the one body, so that neither is left unproved. The limits
//! arrive as one opaque `Limits`, so that `max_parts`, `max_part_head_bytes` and
//! `max_total_bytes` are each unknown to it too, and the scratch arrives as an
//! opaque slice, so that its length is. That is what keeps the proof from being
//! specialised to one bound.
//!
//! # One `S` per feed
//!
//! `FormData::feed` and `finish` do nothing with `S` beyond calling the
//! framer's own, and the event code behind them is not generic. So the second
//! shim's `S`, which is `&mut [u8]`, stands for every `S` the discontiguous
//! feed takes, and the `[u8; 0]` that `from_content_type` builds is the
//! contiguous feed's. A change that gave `FormData` more to do with `S` than
//! that would stop this from holding.
//!
//! # `media_type` is reached from ONE shim
//!
//! `http-semantics/tests/no_panic.rs` records, in its section on `fn` pointers,
//! that two shims reaching one instantiation of a list walk, which takes its
//! member rule as a `fn` pointer, empty each other's proofs and fail the link
//! naming both. The HTTP arm of `MediaType::params`, which `read_boundary`
//! walks, is such a walk. So only `shim_form_data_contiguous` builds from a
//! `Content-Type`, and the second shim takes its boundary bare. That is a
//! precaution taken from the neighbouring file's measurement, not one measured
//! for this crate. Do not give the second shim `from_content_type_with_scratch`,
//! and do not add a shim over `read_boundary` or `media_type`.
//!
//! # What is NOT proved
//!
//! Said where the coverage is claimed, rather than left to be inferred from its
//! absence:
//!
//! * **`DispositionValue::to_decoded`.** It allocates, and its documentation
//!   records the allocation-error handler as the caveat it adds to the crate's
//!   panic-free claim.
//! * **The `Display` impls.** The ones `thiserror` writes for `FormDataError`
//!   and `DecodeTooLong`, and `PartField`'s. No shim formats an error: the
//!   shims read an error as one tag.
//! * **Another `S`.** `Box<[u8]>` and `[u8; N]` are thin wrappers around the
//!   same event code, and a panic inside a caller's own `as_mut` is the
//!   caller's.
//! * **`from_content_type_with_scratch`**, for the reason above. It is
//!   `from_content_type`'s boundary reader followed by
//!   `from_boundary_with_scratch`, and both halves are driven.
//! * **`Limits`' builders.** They run at the call sites, and each is a field
//!   write. Its accessors are reached inside the reader.
//! * **A part's media type beyond its type and subtype.** The shims read those
//!   two lengths. `MediaType::params` over a part's `Content-Type` is the
//!   RFC 2045 arm, which no shim here walks.
//!
//! # Every argument goes through `black_box`
//!
//! Not a style choice: without it this file proves NOTHING. A shim called only
//! with compile-time constants is constant-folded before `no-panic`'s guard is
//! evaluated, so the call disappears, the body is never instantiated over
//! unknown input, and the symbol whose presence would fail the link is never
//! emitted. `http-semantics/tests/no_panic.rs` gives the long form. Every call
//! of a shim wraps EVERY argument in `black_box`, and every call either feeds
//! an assertion or is itself wrapped in `black_box`, which is what
//! `cargo run -p xtask -- shim-check` reads this file for.
//!
//! `the_link_proof_is_not_vacuous` is the permanent check that this still
//! holds: under the internal `test-no-panic-lie` feature the file grows one
//! shim with a deliberately reachable panic, fed through `black_box` exactly as
//! the real ones are, and BUILDING IT MUST FAIL. CI asserts that failure, so a
//! future change that disarms the guard turns that step green and reds the
//! build.
//!
//! # Running it
//!
//! Run it the way CI does. Two settings are part of the invocation rather than
//! optimizations:
//!
//! * **release.** `no-panic` only proves anything once the optimizer has pruned
//!   provably-dead panic branches. In debug the link guard is disabled (see the
//!   macro below) and would otherwise false-positive.
//! * **fat LTO.** The shims live in this test binary, and the code under test
//!   lives in `formdata-proto` and `http-semantics`, whose leaves are not all
//!   `#[inline]`. Without whole-program optimization the linker sees an opaque
//!   cross-crate call that might unwind, and every shim false-positives
//!   regardless of its body. It is set on the command line so the crate's own
//!   release profile stays untouched.
//!
//! ```sh
//! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p formdata-proto --release --features test-no-panic --test no_panic
//!
//! # …and the lie-check, which MUST fail to build:
//! ! CARGO_PROFILE_RELEASE_LTO=fat \
//!   cargo test -p formdata-proto --release --features test-no-panic-lie --test no_panic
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

use formdata_proto::{
  DispositionValue, Event, Flavour, FormData, FormDataError, Limits, PartContentType, ValueForm,
};

// ── the reader ───────────────────────────────────────────────────────────────

/// The longest boundary RFC 2046 §5.1.1 allows, 70 bytes, that holds every kind
/// of byte its `bchars` admit, a space among them.
const LONGEST_BOUNDARY: &[u8] =
  b"----=_Part_123_4567890.abc defghij(klm)nopq+rst,uvwxyz/ABC:DEFG=HIJ?'Z";

/// What `shim_form_data_contiguous` and `shim_form_data_scratch` add up for one
/// value: its raw length, a tag for its form, every chunk of its decoded view,
/// and what `decode_into` answers over the buffer the caller gave it.
///
/// `ValueForm` is `#[non_exhaustive]`, so its match keeps an arm for a form
/// that a later version adds.
fn value_digest(value: DispositionValue<'_>, out: &mut [u8]) -> usize {
  let tag = match value.form() {
    ValueForm::Token => 1,
    ValueForm::Quoted => 2,
    ValueForm::Extended => 3,
    _ => 4,
  };
  let mut seen = value.raw().len().wrapping_add(tag);
  for chunk in value.decoded() {
    seen = seen.wrapping_add(chunk.len());
  }
  match value.decode_into(out) {
    Ok(decoded) => seen.wrapping_add(decoded.len()),
    Err(too_long) => seen.wrapping_add(too_long.decoded_len()),
  }
}

/// What the two shims add up for one event: every byte a part's accessors hand
/// out, a `Data`'s length, and a tag for each other event and for an error.
fn digest(event: Result<Event<'_>, FormDataError>, out: &mut [u8]) -> usize {
  match event {
    Ok(Event::Part(part)) => {
      let mut seen = 1usize;
      if let Some(name) = part.name() {
        seen = seen.wrapping_add(value_digest(name, out));
      }
      if let Some(filename) = part.filename() {
        seen = seen.wrapping_add(value_digest(filename, out));
      }
      seen = seen.wrapping_add(match part.content_type() {
        PartContentType::Absent => 1,
        PartContentType::Parsed(media) => media.ty().len().wrapping_add(media.subtype().len()),
        PartContentType::Unreadable(raw) => raw.len(),
      });
      seen.wrapping_add(part.transfer_encoding().map_or(0, <[u8]>::len))
    }
    Ok(Event::Data(data)) => data.len(),
    Ok(Event::PartEnd) => 2,
    Ok(Event::End) => 3,
    Err(_) => 5,
  }
}

no_panic_shim! {
  /// Shim over the contiguous reader — `from_content_type`, then `feed` over
  /// every input in turn, `finish`, and each event read out by `digest`.
  ///
  /// The reader is BUILT inside, from a `Content-Type` value and limits that
  /// each arrive opaque, so the media type's reader, `read_boundary` and
  /// `unescape_into` are proved over unknown input. The built reader then goes
  /// through `black_box` itself before its first feed: see the module doc for
  /// what that keeps compiled.
  ///
  /// `out` is the buffer `decode_into` copies into, and arrives opaque, so both
  /// of its answers are compiled for real.
  ///
  /// Returns a digest of every event and every count, with a refused value as
  /// zero, so nothing here is optimized out as unused.
  fn shim_form_data_contiguous(
    content_type: &[u8],
    limits: Limits,
    inputs: &[&[u8]],
    out: &mut [u8],
  ) -> usize {
    let Ok(form) = FormData::from_content_type(content_type, limits) else {
      return 0;
    };
    let mut form = black_box(form);
    let mut seen = 1usize;
    for input in inputs {
      let mut events = form.feed(input);
      while let Some(event) = events.next() {
        seen = seen.wrapping_add(digest(event, out));
      }
      seen = seen.wrapping_add(events.consumed());
    }
    let mut end = form.finish();
    while let Some(event) = end.next() {
      seen = seen.wrapping_add(digest(event, out));
    }
    seen.wrapping_add(end.consumed())
  }
}

no_panic_shim! {
  /// Shim over the discontiguous reader — `from_boundary_with_scratch`, then
  /// `feed` over every input in turn, `finish`, each event read out by
  /// `digest`, and `into_scratch`.
  ///
  /// The reader is BUILT inside, from a boundary, a flavour, a scratch and
  /// limits that each arrive opaque, so the constructor's check of the scratch
  /// against `max_part_head_bytes` and its copy of the delimiter are proved
  /// over unknown input and over every scratch length. The built reader then
  /// goes through `black_box` itself before its first feed.
  ///
  /// The one instantiation is `S` as `&mut [u8]`, and it covers every `S`: see
  /// the module doc.
  ///
  /// Returns a digest of every event and every count, with a refused value as
  /// zero, so nothing here is optimized out as unused.
  fn shim_form_data_scratch(
    boundary: &[u8],
    flavour: Flavour,
    scratch: &mut [u8],
    limits: Limits,
    inputs: &[&[u8]],
    out: &mut [u8],
  ) -> usize {
    let Ok(form) = FormData::from_boundary_with_scratch(boundary, flavour, scratch, limits) else {
      return 0;
    };
    let mut form = black_box(form);
    let mut seen = 1usize;
    for input in inputs {
      let mut events = form.feed(input);
      while let Some(event) = events.next() {
        seen = seen.wrapping_add(digest(event, out));
      }
      seen = seen.wrapping_add(events.consumed());
    }
    {
      let mut end = form.finish();
      while let Some(event) = end.next() {
        seen = seen.wrapping_add(digest(event, out));
      }
      seen = seen.wrapping_add(end.consumed());
    }
    seen.wrapping_add(form.into_scratch().len())
  }
}

/// One call of `shim_form_data_contiguous`, with every argument and its answer
/// through `black_box`.
fn run_contiguous(content_type: &[u8], limits: Limits, inputs: &[&[u8]], out: &mut [u8]) -> usize {
  black_box(shim_form_data_contiguous(
    black_box(content_type),
    black_box(limits),
    black_box(inputs),
    black_box(out),
  ))
}

/// One call of `shim_form_data_scratch`, with every argument and its answer
/// through `black_box`.
fn run_scratch(
  boundary: &[u8],
  flavour: Flavour,
  scratch: &mut [u8],
  limits: Limits,
  inputs: &[&[u8]],
  out: &mut [u8],
) -> usize {
  black_box(shim_form_data_scratch(
    black_box(boundary),
    black_box(flavour),
    black_box(scratch),
    black_box(limits),
    black_box(inputs),
    black_box(out),
  ))
}

#[test]
fn form_data_contiguous_is_panic_free() {
  let mut out = [0u8; 64];
  let content_type: &[u8] = b"multipart/form-data; boundary=B";
  // Two parts behind a preamble, and an epilogue behind the close line. The
  // first part has a quoted name. The second has a name and a filename that
  // each hold escapes, and the two other fields a head is read for.
  let form: &[u8] = b"preamble\r\n--B\r\nContent-Disposition: form-data; name=\"a\"\r\n\r\nab\r\n\
                      --B\r\nContent-Disposition: form-data; name=\"f\"; \
                      filename=\"x%22y\\\"z.txt\"\r\n\
                      Content-Type: text/plain; charset=us-ascii\r\n\
                      Content-Transfer-Encoding: binary\r\n\r\ncd\r\n--B--\r\nepilogue";
  // The shim's digest of both parts' events, read to their end, and of what
  // each cursor consumed, is asserted above a floor that was counted by hand
  // from the form and not measured. The floor bounds the digest from below and
  // does not pin it: it asks that the events were read.
  assert!(run_contiguous(content_type, Limits::new(), &[form], &mut out) > 70);
  // A buffer shorter than every decoded value, so `decode_into` answers
  // `DecodeTooLong` for each.
  assert!(run_contiguous(content_type, Limits::new(), &[form], &mut out[..0]) > 70);
  // The same form in three inputs, cut inside a head and inside a delimiter
  // line. The contiguous feed leaves the bytes it could not use for the caller
  // to offer again, which the shim does not do, so what is asserted is that the
  // reader was built.
  let pieces: [&[u8]; 3] = [&form[..40], &form[40..130], &form[130..]];
  assert!(run_contiguous(content_type, Limits::new(), &pieces, &mut out) > 0);
  // A close-delimiter line with no CRLF behind it, which only `finish` proves,
  // and a body that never ends.
  let unterminated: &[u8] = b"--B\r\nContent-Disposition: form-data; name=a\r\n\r\nx\r\n--B--";
  assert!(run_contiguous(content_type, Limits::new(), &[unterminated], &mut out) > 12);
  let never_ends: &[u8] = b"--B\r\nContent-Disposition: form-data; name=a\r\n\r\nxyz";
  assert!(run_contiguous(content_type, Limits::new(), &[never_ends], &mut out) > 0);
  // The three limits, each at both of its edges: one that refuses the first
  // thing it counts, and one that refuses nothing.
  for limits in [
    Limits::new().with_max_parts(0),
    Limits::new().with_max_parts(1),
    Limits::new().with_max_part_head_bytes(0),
    Limits::new().with_max_part_head_bytes(20),
    Limits::new().with_max_total_bytes(0),
    Limits::new().with_max_total_bytes(30),
    Limits::new()
      .with_max_parts(0)
      .with_max_part_head_bytes(0)
      .with_max_total_bytes(0),
    Limits::new()
      .with_max_parts(usize::MAX)
      .with_max_part_head_bytes(usize::MAX)
      .with_max_total_bytes(u64::MAX),
  ] {
    assert!(run_contiguous(content_type, limits, &[form], &mut out) > 0);
  }
  // A head with each fault the interpretation has, and a head each of whose
  // values is in another form: a `name*`, a token, an empty quoted value, and a
  // `Content-Type` that RFC 2045 cannot read. And a `filename` and a
  // `filename*` spelled as .NET writes the pair, so that the pair is checked
  // and admitted and the part is read.
  for body in [
    b"--B\r\n\r\nx\r\n--B--\r\n".as_slice(),
    b"--B\r\nContent-Disposition: attachment; name=a\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a; name*=utf-8''b\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a; filename=b; filename*=utf-8''c\r\n\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a; filename=\"c d\"; filename*=utf-8''c%20d\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name*=iso-8859-1''a\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=\"a\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a b\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data;\r\n name=a\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a\r\nContent-Disposition: x\r\n\r\n",
    b"--B\r\nContent-Type text/plain\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a\nx\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name*=utf-8''a%20b%ZZ\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name*=UTF-8'en'%E2%82%AC; filename=\"\"\r\n\
      Content-Type: jpeg\r\nContent-Transfer-Encoding:  8bit \r\n\r\nx\r\n--B--\r\n",
  ] {
    assert!(run_contiguous(content_type, Limits::new(), &[body], &mut out) > 0);
  }
  // With `refuse_extended_filename` enabled: a .NET pair, a reversed pair, a
  // lone `filename`, a lone `filename*`, and lone and paired continuations.
  let strict = Limits::new().with_refuse_extended_filename(true);
  for body in [
    b"--B\r\nContent-Disposition: form-data; name=a; filename=\"c d\"; filename*=utf-8''c%20d\r\n\r\nx\r\n--B--\r\n".as_slice(),
    b"--B\r\nContent-Disposition: form-data; name=a; filename*=utf-8''c; filename=c\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a; filename=c.txt\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a; filename*=utf-8''c.txt\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a; filename*0=c.txt\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a; filename*0*=utf-8''c\r\n\r\nx\r\n--B--\r\n",
    b"--B\r\nContent-Disposition: form-data; name=a; filename=c; filename*0=c\r\n\r\nx\r\n--B--\r\n",
  ] {
    assert!(run_contiguous(content_type, strict, &[body], &mut out) > 0);
  }
  // The 70-byte boundary, quoted, over a body that holds none of it; and a
  // `Content-Type` that spells the type and the group's name in another case,
  // with another parameter on either side of the boundary.
  let quoted = [
    b"multipart/form-data; boundary=\"".as_slice(),
    LONGEST_BOUNDARY,
    b"\"",
  ]
  .concat();
  assert!(run_contiguous(&quoted, Limits::new(), &[b"x".as_slice()], &mut out) > 0);
  assert!(
    run_contiguous(
      b"Multipart/Form-Data; charset=utf-8; BOUNDARY=\"x y\"; x=y",
      Limits::new(),
      &[b"--x y\r\n\r\n".as_slice()],
      &mut out
    ) > 0
  );
  // Refused at construction: a value that is no media type, one that is not
  // `multipart/form-data`, no boundary, two of the group and a starred one
  // alone, a boundary whose escapes leave a byte outside RFC 2046's set or end
  // in a space, one that never closes, and one a byte past 70.
  let long = [b"multipart/form-data; boundary=".as_slice(), &[b'a'; 71]].concat();
  for value in [
    b"".as_slice(),
    b"text/plain",
    b"multipart/mixed; boundary=B",
    b"multipart/form-data",
    b"multipart/form-data; boundary=a; BOUNDARY=b",
    b"multipart/form-data; boundary=a; boundary*=utf-8''b",
    b"multipart/form-data; boundary*=utf-8''B",
    b"multipart/form-data; boundary=\"a\\\"b\"",
    b"multipart/form-data; boundary=\"a \"",
    b"multipart/form-data; boundary=",
    b"multipart/form-data; boundary=\"B",
    long.as_slice(),
  ] {
    assert_eq!(
      run_contiguous(value, Limits::new(), &[form], &mut out),
      0,
      "{value:?}"
    );
  }
}

#[test]
fn form_data_scratch_is_panic_free() {
  let mut scratch = [0u8; 64];
  let mut out = [0u8; 64];
  let limits = Limits::new().with_max_part_head_bytes(64);
  // Two parts in three inputs: a head that runs past the first input's end,
  // and a close line whose prefix runs past the second's. The shim's digest of
  // their events and of what each cursor consumed is asserted above a floor
  // counted by hand and not measured, which bounds it from below and does not
  // pin it.
  let held: [&[u8]; 3] = [
    b"--B\r\nContent-Disposition: form-data; name=\"a\"\r",
    b"\n\r\nab\r\n--B\r\nContent-Disposition: form-data; name=b; filename=f.txt\r\n\r\ncd\r\n-",
    b"-B--\r\n",
  ];
  assert!(run_scratch(b"B", Flavour::Form, &mut scratch, limits, &held, &mut out) > 40);
  // A buffer shorter than every decoded value.
  assert!(
    run_scratch(
      b"B",
      Flavour::Form,
      &mut scratch,
      limits,
      &held,
      &mut out[..0]
    ) > 40
  );
  // The same kind of form a byte at a time, with a `name*` that carries an
  // escape and an empty filename; each input is consumed whole, so the pieces
  // may be of any length.
  let body: &[u8] = b"--B\r\nContent-Disposition: form-data; name*=utf-8''a%20b\r\n\r\nx\r\n\
                      --B\r\nContent-Disposition: form-data; name=\"c\"; filename=\"\"\r\n\r\n\
                      \r\n--B--\r\n";
  let single: Vec<&[u8]> = body.chunks(1).collect();
  assert!(run_scratch(b"B", Flavour::Form, &mut scratch, limits, &single, &mut out) > 0);
  // The nested flavour, whose parts need no name or no disposition, and the
  // form flavour over the same body, which refuses the first part's head.
  let nested: &[u8] = b"--B\r\nContent-Type: text/plain\r\n\r\nx\r\n--B\r\n\
                        Content-Disposition: file; filename=\"a%0D.txt\"\r\n\r\ny\r\n--B--\r\n";
  for flavour in [Flavour::Nested, Flavour::Form] {
    assert!(run_scratch(b"B", flavour, &mut scratch, limits, &[nested], &mut out) > 0);
  }
  // A head with each fault the interpretation has, in each flavour, and a body
  // that never ends. And a head, within the 64-byte bound, whose `filename`
  // and `filename*` are spelled as .NET writes the pair: the nested flavour
  // reads the part, and the form flavour admits the pair and then refuses the
  // head for its missing name.
  for flavour in [Flavour::Form, Flavour::Nested] {
    for body in [
      b"--B\r\n\r\nx\r\n--B--\r\n".as_slice(),
      b"--B\r\nContent-Disposition: attachment; name=a\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data; name=a; name*=utf-8''b\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data; name=a; filename=b; filename*=utf-8''c\r\n\r\n",
      b"--B\r\nContent-Disposition: form-data; filename=c; filename*=utf-8''c\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data; name*=iso-8859-1''a\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data; name=\"a\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data;\r\n name=a\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Type text/plain\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data; name=a\nx\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data; name=a\r\n\r\nxyz",
    ] {
      assert!(run_scratch(b"B", flavour, &mut scratch, limits, &[body], &mut out) > 0);
    }
    let strict = limits.with_refuse_extended_filename(true);
    for body in [
      b"--B\r\nContent-Disposition: form-data; filename=c; filename*=utf-8''c\r\n\r\nx\r\n--B--\r\n".as_slice(),
      b"--B\r\nContent-Disposition: form-data; filename*=utf-8''c; filename=c\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data; filename*=utf-8''c\r\n\r\nx\r\n--B--\r\n",
      b"--B\r\nContent-Disposition: form-data; filename*0=c\r\n\r\nx\r\n--B--\r\n",
    ] {
      assert!(run_scratch(b"B", flavour, &mut scratch, strict, &[body], &mut out) > 0);
    }
  }
  // A head of exactly the bound, 38 bytes, in a scratch of exactly the bound,
  // with its blank line split; and the same head one byte over a bound of 37.
  let exact: [&[u8]; 3] = [
    b"--B\r\nContent-",
    b"Disposition: form-data; name=a\r",
    b"\n\r\nx",
  ];
  for bound in [38, 37] {
    assert!(
      run_scratch(
        b"B",
        Flavour::Form,
        &mut scratch[..bound],
        Limits::new().with_max_part_head_bytes(bound),
        &exact,
        &mut out
      ) > 0
    );
  }
  // The other two limits, each at the edge that refuses the first thing it
  // counts and at the edge that refuses nothing, and all three at zero in a
  // scratch of no length.
  for limits in [
    limits.with_max_parts(0),
    limits.with_max_parts(1),
    limits.with_max_total_bytes(0),
    limits.with_max_total_bytes(30),
    limits
      .with_max_parts(usize::MAX)
      .with_max_total_bytes(u64::MAX),
  ] {
    assert!(run_scratch(b"B", Flavour::Form, &mut scratch, limits, &held, &mut out) > 0);
  }
  let zero = Limits::new()
    .with_max_parts(0)
    .with_max_part_head_bytes(0)
    .with_max_total_bytes(0);
  assert!(
    run_scratch(
      b"B",
      Flavour::Form,
      &mut scratch[..0],
      zero,
      &held,
      &mut out
    ) > 0
  );
  // The 70-byte boundary, over a body that holds none of it.
  assert!(
    run_scratch(
      LONGEST_BOUNDARY,
      Flavour::Form,
      &mut scratch,
      limits,
      &[b"x".as_slice()],
      &mut out
    ) > 0
  );
  // Refused at construction: a bound longer than the scratch, the default
  // bound over a scratch that cannot hold it, a bound no scratch holds, and a
  // boundary that ends in a space.
  assert_eq!(
    run_scratch(
      b"B",
      Flavour::Form,
      &mut scratch[..8],
      limits,
      &held,
      &mut out
    ),
    0
  );
  assert_eq!(
    run_scratch(
      b"B",
      Flavour::Form,
      &mut scratch,
      Limits::new(),
      &held,
      &mut out
    ),
    0
  );
  assert_eq!(
    run_scratch(
      b"B",
      Flavour::Form,
      &mut scratch,
      Limits::new().with_max_part_head_bytes(usize::MAX),
      &held,
      &mut out
    ),
    0
  );
  assert_eq!(
    run_scratch(b"a ", Flavour::Form, &mut scratch, limits, &held, &mut out),
    0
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
