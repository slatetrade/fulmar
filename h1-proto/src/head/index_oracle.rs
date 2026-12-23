//! Holds the index-first reader to the exact path and to the frozen scalar
//! scanner of [`oracle`](super::oracle), on every tier that this CPU has.

use memspan::{Tier, TierKind};

use super::{
  LineEnd,
  fields::{
    FirstPass, MIN_LENGTH, PlainLine, PlainRequestLine, first_pass, has_index, read_head_if_room,
    read_head_without_spans,
  },
  index::Positions,
  oracle,
  received::{FieldTable, FirstLine, Received},
  request_line::{RequestLine, Target, parse_request_line_body},
  scan::{KeyFields, MAX_HEADERS, scan_head_from_buffer},
  stateless::{
    HeaderSlots, ParseOptions, ParsedHeaders, parse_request_head_indexed,
    parse_request_head_strict, parse_response_head_indexed, parse_response_head_strict,
    skip_leading_empty_lines_capped,
  },
  status_line::{StatusLine, parse_status_line_body},
  swar::{is_origin_fast_bytes, is_simple_host_authority},
  view::HeadView,
};
use crate::validate::{check_target_method, host_value_is_valid, validate_request};

const KINDS: [TierKind; 6] = [
  TierKind::Avx512,
  TierKind::Avx2,
  TierKind::Sse2,
  TierKind::Neon,
  TierKind::Simd128,
  TierKind::Scalar,
];

/// The tiers that this CPU has, the best one first.
pub(super) fn tiers() -> impl Iterator<Item = Tier> {
  let best = Tier::current();
  KINDS
    .into_iter()
    .map(move |kind| (kind, best.at_most(kind)))
    .filter(|(kind, tier)| tier.kind() == *kind)
    .map(|(_, tier)| tier)
}

/// Reads `input` as a request and as a response, on every tier, and panics where
/// the index changes anything: the verdict, the error, its offset, the head's end,
/// its start line, its framing, a span or the key-field record.
///
/// It also panics where the index leaves a valid head of enough bytes to the exact
/// path, a plain one to its second pass, or a plain start line or `Host` to their
/// codecs. Otherwise an index that never answers would pass.
pub(crate) fn assert_index_agrees(input: &[u8], options: ParseOptions) {
  for tier in tiers() {
    assert_request_agrees(tier, input, options);
    assert_response_agrees(tier, input, options);
  }
}

/// Slots that an earlier head has left behind, as a caller hands them in again. Their
/// scratch space holds no position of any head, to show that none is read before it
/// is written.
fn used_slots() -> HeaderSlots<MAX_HEADERS> {
  let mut slots = HeaderSlots::new();
  let earlier = b"GET /seed HTTP/1.1\r\nHost: seed\r\nX-Seed: 1\r\n\r\n";
  let earlier = parse_request_head_strict(earlier, &mut slots, ParseOptions::strict());
  assert!(matches!(earlier, Ok(Some(_))));
  *slots.positions_mut() = Positions::poisoned();
  slots
}

pub(super) fn assert_request_agrees(tier: Tier, input: &[u8], options: ParseOptions) {
  let mut want_slots = HeaderSlots::<MAX_HEADERS>::new();
  let mut got_slots = used_slots();
  let want = parse_request_head_strict(input, &mut want_slots, options);
  let got = parse_request_head_indexed(tier, input, &mut got_slots, options);
  let is_valid = match (&got, &want) {
    (Ok(Some(got)), Ok(Some(want))) => {
      assert_eq!(got.consumed(), want.consumed());
      assert_same_request_line(&got.request_line(), &want.request_line());
      assert_same_place(got.method_bytes(), want.method_bytes());
      assert_eq!(got.target_bytes(), want.target_bytes());
      assert_eq!(got.version(), want.version());
      assert_eq!(got.framing(), want.framing());
      assert_same_fields(got.headers(), want.headers());
      true
    }
    (Ok(None), Ok(None)) => false,
    (Err(got), Err(want)) if got == want => false,
    _ => panic!("{tier:?} on {input:?}: {got:?}, and the exact path {want:?}"),
  };
  assert!(is_valid || got_slots.is_empty(), "{tier:?} on {input:?}");

  let skip = skip_leading_empty_lines_capped(input, options.leading_empty_lines());
  let region = input.get(skip.unwrap_or(input.len())..).unwrap_or_default();
  assert_connection_agrees::<RequestLine<'_>>(tier, region, is_valid, &mut Lent::new());
  assert_scan_agrees::<PlainRequestLine>(tier, region, options, is_valid, |line, body| {
    let want = parse_request_line_body(body).ok().filter(|line| {
      let has_plain_target = match line.target {
        Target::Origin { path_and_query } => is_origin_fast_bytes(path_and_query.as_bytes()),
        _ => false,
      };
      has_plain_target
        && line.method != "CONNECT"
        && (body.ends_with(b" HTTP/1.1") || body.ends_with(b" HTTP/1.0"))
    });
    assert_eq!(line.is_some(), want.is_some(), "{tier:?} on {body:?}");
    if let (Some(line), Some(want)) = (line, want) {
      assert_same_request_line(&line.text(body), &want);
      assert_eq!(check_target_method(&want), Ok(()));
    }
  });
}

pub(super) fn assert_response_agrees(tier: Tier, input: &[u8], options: ParseOptions) {
  let mut want_slots = HeaderSlots::<MAX_HEADERS>::new();
  let mut got_slots = used_slots();
  let want = parse_response_head_strict(input, &mut want_slots, options);
  let got = parse_response_head_indexed(tier, input, &mut got_slots, options);
  let is_valid = match (&got, &want) {
    (Ok(Some(got)), Ok(Some(want))) => {
      assert_eq!(got.consumed(), want.consumed());
      assert_same_status_line(&got.status_line(), &want.status_line());
      assert_eq!(got.framing(), want.framing());
      assert_same_fields(got.headers(), want.headers());
      true
    }
    (Ok(None), Ok(None)) => false,
    (Err(got), Err(want)) if got == want => false,
    _ => panic!("{tier:?} on {input:?}: {got:?}, and the exact path {want:?}"),
  };
  assert!(is_valid || got_slots.is_empty(), "{tier:?} on {input:?}");

  assert_connection_agrees::<StatusLine<'_>>(tier, input, is_valid, &mut Lent::new());
  assert_scan_agrees::<StatusLine<'_>>(tier, input, options, is_valid, |line, body| {
    let want = parse_status_line_body(body)
      .ok()
      .filter(|_| body.starts_with(b"HTTP/1.1 ") || body.starts_with(b"HTTP/1.0 "));
    assert_eq!(line.is_some(), want.is_some(), "{tier:?} on {body:?}");
    if let (Some(line), Some(want)) = (line, want) {
      assert_same_status_line(line, &want);
    }
  });
}

/// What a driver lends: room for the places of all fields, and too little for most heads.
struct Lent {
  all: HeaderSlots<MAX_HEADERS>,
  two: HeaderSlots<2>,
}

impl Lent {
  /// With scratch space that holds no position of any head.
  fn new() -> Self {
    let (mut all, two) = (HeaderSlots::new(), HeaderSlots::new());
    *all.positions_mut() = Positions::poisoned();
    Self { all, two }
  }
}

/// What the index reads for a connection at this tier, with room for the places of the
/// fields and without. `is_valid` says that the exact path of the stateless parsers
/// accepts the head.
fn assert_connection_agrees<'a, L: FirstLine<'a>>(
  tier: Tier,
  region: &'a [u8],
  is_valid: bool,
  lent: &'a mut Lent,
) {
  let mut head = Received::<L>::empty();
  let is_read = head.read_at(tier, region, &mut FieldTable::none());

  for (mut table, room) in [(lent.all.lend(), MAX_HEADERS), (lent.two.lend(), 2)] {
    let mut placed = Received::<L>::empty();
    assert_eq!(placed.read_at(tier, region, &mut table), is_read);
    if is_read {
      let count = placed.view().field_count();
      assert_eq!(
        placed.view().places(),
        if count <= room { count } else { 0 }
      );
      assert_received_agrees(&placed, region);
    }
  }

  if is_read {
    return assert_received_agrees(&head, region);
  }
  let can_index = region.len() >= MIN_LENGTH && has_index(tier.kind());
  let is_scanned = matches!(scan_head_from_buffer(region, &mut []), Ok(Some(_)));
  assert!(
    !(can_index && is_valid && is_scanned),
    "{tier:?} leaves a connection's valid head to the scanner: {region:?}"
  );
}

/// A head that the index has read for a connection, against the scanner alone. The
/// tests and fuzz targets of a connection run it over every head that they send.
pub(super) fn assert_received_agrees<'a, L: FirstLine<'a>>(
  head: &Received<'a, L>,
  input: &'a [u8],
) {
  let view = head.view();
  let block = view.block();
  let Ok(Some((end, want))) = scan_head_from_buffer(input, &mut []) else {
    panic!("the index has read a head that the scanner refuses: {input:?}");
  };
  assert_eq!(end, block.len(), "{input:?}");
  assert_same_place(block, want.block());
  oracle::assert_views_eq(block, view, &want);
  L::assert_agrees(head, &want);
}

/// The line, the framing and the directives of a request, or its error, against the
/// codec and the validation over the scanner's view.
pub(super) fn assert_same_request<'a>(head: &Received<'a, RequestLine<'a>>, view: &HeadView<'a>) {
  let mut head = *head;
  let got = head
    .read_line()
    .and_then(|()| Ok((*head.line(), head.validate()?)));
  let want = parse_request_line_body(view.start_line_body())
    .and_then(|line| Ok((line, validate_request(&line, view)?)));
  match (got, want) {
    (Ok((got, got_verdict)), Ok((want, want_verdict))) => {
      assert_same_request_line(&got, &want);
      assert_eq!(got_verdict, want_verdict);
    }
    (got, want) => assert_eq!(got.err(), want.err(), "{:?}", view.block()),
  }
}

/// The line of a response, or its error, against the codec.
pub(super) fn assert_same_response<'a>(head: &Received<'a, StatusLine<'a>>, view: &HeadView<'a>) {
  let mut head = *head;
  let got = head.read_line().map(|()| *head.line());
  match (got, parse_status_line_body(view.start_line_body())) {
    (Ok(got), Ok(want)) => assert_same_status_line(&got, &want),
    (got, want) => assert_eq!(got.err(), want.err(), "{:?}", view.block()),
  }
}

fn assert_same_request_line(got: &RequestLine<'_>, want: &RequestLine<'_>) {
  assert_same_place(got.method.as_bytes(), want.method.as_bytes());
  assert_eq!(got.target, want.target);
  assert_eq!(got.version, want.version);
}

fn assert_same_status_line(got: &StatusLine<'_>, want: &StatusLine<'_>) {
  assert_eq!(got.version, want.version);
  assert_eq!(got.code, want.code);
  assert_same_place(got.reason, want.reason);
}

fn assert_same_fields(got: ParsedHeaders<'_, '_>, want: ParsedHeaders<'_, '_>) {
  assert_eq!(got.len(), want.len());
  for (got, want) in got.zip(want) {
    assert_same_place(got.name_bytes(), want.name_bytes());
    assert_same_place(got.value(), want.value());
  }
}

/// The same bytes at the same place in the input, also when there are none.
fn assert_same_place(got: &[u8], want: &[u8]) {
  assert_eq!((got.as_ptr(), got), (want.as_ptr(), want));
}

/// The scan alone: what the index says about the head at the start of `region`,
/// against the frozen scanner. `is_valid` says that the exact path accepts it.
/// `check_line` gets the start line, if the index has read it, and its bytes.
fn assert_scan_agrees<'a, L: PlainLine<'a>>(
  tier: Tier,
  region: &'a [u8],
  options: ParseOptions,
  is_valid: bool,
  check_line: impl FnOnce(Option<&L>, &'a [u8]),
) {
  let bounded = region.get(..options.max_head_bytes()).unwrap_or(region);
  let most_fields = options.max_headers().min(MAX_HEADERS);
  let mut slots = HeaderSlots::<MAX_HEADERS>::new();
  let spans = slots.spans_mut().get_mut(..most_fields).unwrap_or_default();
  let mut positions = Positions::new();

  let first = first_pass::<L>(tier, bounded, &mut positions, spans);
  let mut key = KeyFields::default();
  let read = read_head_if_room::<L>(tier, bounded, &mut positions, spans, &mut key);
  let has_room = read.is_ok();
  let head = read.ok().flatten();
  if is_valid && bounded.len() >= MIN_LENGTH && has_index(tier.kind()) {
    let end = head.as_ref().map(|head| head.end);
    let Some(block) = end.and_then(|end| bounded.get(..end)) else {
      panic!("{tier:?} leaves a valid head to the exact path: {bounded:?}");
    };
    assert_eq!(
      first == FirstPass::Head,
      is_plain(block),
      "{tier:?}, the first pass answers {first:?} on {block:?}"
    );
  }
  let mut other_key = KeyFields::default();
  let mut other_positions = Positions::poisoned();
  let other =
    read_head_without_spans::<L, false>(tier, bounded, &mut other_positions, &mut other_key);
  let Some(head) = head else {
    assert_ne!(first, FirstPass::Head);
    // Without spans the options do not say how many fields are too many.
    assert!(other.is_none_or(|other| !has_room && other.field_count > most_fields));
    return;
  };
  let Some(other) = other else {
    panic!("{tier:?} reads this head only when it keeps spans: {bounded:?}");
  };
  assert_eq!(
    (
      other.end,
      other.start_line_end,
      other.field_count,
      other.host_is_plain,
      other.line.is_some()
    ),
    (
      head.end,
      head.start_line_end,
      head.field_count,
      head.host_is_plain,
      head.line.is_some()
    ),
    "{tier:?} on {bounded:?}"
  );
  oracle::assert_key_fields_eq(bounded, &other_key, &key);

  assert_eq!(
    oracle::find_head_end_capped(bounded, 0, options.max_head_bytes()),
    Ok(Some(head.end)),
    "{tier:?} on {bounded:?}"
  );
  let block = bounded.get(..head.end).unwrap_or_default();
  let mut found = slots.commit(head.field_count).iter();
  let view = oracle::scan_head_with(block, block.len(), most_fields, |name, value, value_at| {
    let span = found.next().expect("a span for each field");
    assert_same_place(span.name_in(block).unwrap_or_default(), name);
    assert_same_place(span.value_in(block).unwrap_or_default(), value);
    assert_eq!(usize::from(span.value_start), value_at);
  });
  let view = view.expect("the frozen scanner accepts what the index has read");
  assert!(found.next().is_none());
  assert_eq!(head.start_line_end, view.start_line_bytes().len());
  oracle::assert_key_fields_eq(block, &key, view.key_fields());

  let host = key.host.and_then(|span| span.value_in(block));
  let host = host.filter(|host| host.is_empty() || is_simple_host_authority(host));
  assert_eq!(
    head.host_is_plain,
    L::HAS_HOST && key.host_count == 1 && host.is_some(),
    "{tier:?} on {block:?}"
  );
  assert!(host.is_none_or(host_value_is_valid));

  let body = block.get(..head.start_line_end.saturating_sub(2));
  check_line(head.line.as_ref(), body.unwrap_or_default());
}

/// Whether the first pass has to read this valid head by itself: its lines are
/// printable ASCII, and around each value stands no blank but one SP in front.
fn is_plain(block: &[u8]) -> bool {
  let mut rest = block;
  let mut is_start_line = true;
  while let LineEnd::Crlf { body, end } = oracle::delimit_line(rest) {
    if !body.iter().all(|b| (0x20..=0x7E).contains(b)) {
      return false;
    }
    if !is_start_line && let Some(colon) = body.iter().position(|&b| b == b':') {
      let value = body.get(colon.saturating_add(1)..).unwrap_or_default();
      let value = value.strip_prefix(b" ").unwrap_or(value);
      if value.starts_with(b" ") || value.ends_with(b" ") {
        return false;
      }
    }
    is_start_line = false;
    rest = rest.get(end..).unwrap_or_default();
  }
  true
}

#[cfg(all(test, feature = "std", not(miri)))]
std::thread_local! {
  /// How many passes the index has made on this thread.
  static PASSES: core::cell::Cell<usize> = const { core::cell::Cell::new(0) };
}

/// Each pass over a head says so here, for the test of what a head costs.
#[cfg(all(test, feature = "std", not(miri)))]
pub(super) fn count_pass() {
  PASSES.set(PASSES.get() + 1);
}

// No tier that Miri offers has an index, so there these would test nothing.
#[cfg(all(test, feature = "std", not(miri)))]
mod tests;
