use super::*;

#[test]
fn stream_id_roundtrips() {
  assert_eq!(StreamId::new(7).get(), 7);
}

#[test]
fn transmit_accessors() {
  let t = Transmit::new(StreamKind::OpenRequest, b"hi", true);
  assert_eq!(t.kind(), StreamKind::OpenRequest);
  assert_eq!(t.bytes(), b"hi");
  assert!(t.fin());
  // A `new` transmit is single-segment: one slice, `bytes()` == segment 0.
  assert_eq!(t.segments(), &[b"hi".as_slice()]);
  assert_eq!(t.len(), 2);
  assert!(!t.is_empty());
}

#[test]
fn vectored_transmit_segments_and_len() {
  let header = b"\x00\x05";
  let body = b"hello";
  let t = Transmit::with_segments(
    StreamKind::Existing(StreamId::new(2)),
    [header.as_slice(), body.as_slice()],
    2,
    false,
  );
  let segs = t.segments();
  assert_eq!(segs.len(), 2);
  assert_eq!(segs[0], header);
  assert_eq!(segs[1], body);
  // `bytes()` stays the single-segment view (segment 0 = the frame header).
  assert_eq!(t.bytes(), header);
  assert_eq!(t.len(), header.len() + body.len());
  assert!(!t.is_empty());
}

#[test]
fn vectored_transmit_seg_count_is_clamped() {
  // An out-of-range `seg_count` cannot widen the exposed slice past the array.
  let t = Transmit::with_segments(StreamKind::OpenRequest, [b"a", b"b"], 9, false);
  assert_eq!(t.segments().len(), 2);
}

#[test]
fn empty_transmit_is_empty() {
  let t = Transmit::new(StreamKind::Existing(StreamId::new(1)), &[], true);
  assert!(t.is_empty());
  assert_eq!(t.len(), 0);
  assert!(t.fin());
}

#[test]
fn stream_role_as_str_and_predicates() {
  assert_eq!(StreamRole::Request.as_str(), "request");
  assert_eq!(StreamRole::QpackEncOut.as_str(), "qpack_enc_out");
  assert!(StreamRole::ControlOut.is_control_out());
  assert!(!StreamRole::ControlOut.is_request());
}

#[test]
fn stream_kind_and_event_predicates() {
  assert!(StreamKind::OpenRequest.is_open_request());
  assert!(StreamKind::Existing(StreamId::new(1)).is_existing());
  assert!(Event::Established.is_established());
  assert!(Event::Reset(7).is_reset());
  assert!(!Event::PeerClosed.is_established());
  assert!(Event::PeerClosed.is_peer_closed());
}

#[test]
fn reset_stream_kind_carries_id_and_code() {
  let kind = StreamKind::ResetStream {
    id: StreamId::new(4),
    code: 0x010e,
  };
  assert!(kind.is_reset_stream());
  assert!(!kind.is_existing());
  // A RESET_STREAM transmit carries no bytes and is not a FIN (the driver issues a QUIC
  // reset instead of a write).
  let t = Transmit::new(kind, &[], false);
  assert!(t.bytes().is_empty());
  assert!(!t.fin());
  assert!(matches!(
    t.kind(),
    StreamKind::ResetStream { id, code } if id == StreamId::new(4) && code == 0x010e
  ));
}

#[test]
fn stop_sending_kind_carries_id_and_code() {
  let kind = StreamKind::StopSending {
    id: StreamId::new(8),
    code: 0x010b,
  };
  assert!(kind.is_stop_sending());
  assert!(!kind.is_reset_stream());
  // Like a RESET_STREAM it carries no bytes and is not a FIN (the driver issues a QUIC
  // stop-sending instead of a write).
  let t = Transmit::new(kind, &[], false);
  assert!(t.bytes().is_empty());
  assert!(!t.fin());
  assert!(matches!(
    t.kind(),
    StreamKind::StopSending { id, code } if id == StreamId::new(8) && code == 0x010b
  ));
}

#[test]
fn goaway_event_has_only_fallible_accessors() {
  // A method call resolves to an inherent method before a trait's, so these calls reach
  // the trait below only if the `Unwrap` derive generated no panicking
  // `unwrap_go_away*` for `Event::GoAway`: the crate's API is panic-free.
  trait NoPanickingUnwrap {
    fn unwrap_go_away(self) -> u64
    where
      Self: Sized,
    {
      u64::MAX
    }
    fn unwrap_go_away_ref(&self) -> &u64 {
      &u64::MAX
    }
  }
  impl NoPanickingUnwrap for Event {}
  assert_eq!(Event::GoAway(4).unwrap_go_away(), u64::MAX);
  assert_eq!(Event::GoAway(4).unwrap_go_away_ref(), &u64::MAX);
  // The fallible forms stay.
  assert!(Event::GoAway(4).is_go_away());
  assert_eq!(Event::GoAway(4).try_unwrap_go_away().ok(), Some(4));
  assert_eq!(Event::GoAway(4).try_unwrap_go_away_ref().ok(), Some(&4));
  assert!(Event::Established.try_unwrap_go_away().is_err());
}

#[test]
fn transmit_without_fin() {
  let t = Transmit::new(StreamKind::Existing(StreamId::new(3)), b"data", false);
  assert!(!t.fin());
  assert_eq!(t.bytes(), b"data");
  assert!(t.kind().is_existing());
}

/// A rendering written into a fixed buffer: the bare `no_std` tier these tests
/// also run on has no allocator to format into.
struct Rendered {
  bytes: [u8; 4096],
  len: usize,
}

impl Rendered {
  /// `args`, formatted.
  fn new(args: core::fmt::Arguments<'_>) -> Self {
    let mut out = Self {
      bytes: [0; 4096],
      len: 0,
    };
    core::fmt::write(&mut out, args).expect("the rendering fits the fixed buffer");
    out
  }

  fn as_str(&self) -> &str {
    core::str::from_utf8(&self.bytes[..self.len]).expect("a rendering is UTF-8")
  }

  /// This rendering without its whitespace, in which a decimal list is found
  /// whether `{:?}` wrote it on one line or `{:#?}` wrote one element to a line.
  fn squeezed(&self) -> Self {
    use core::fmt::Write as _;

    let mut out = Self {
      bytes: [0; 4096],
      len: 0,
    };
    for ch in self.as_str().chars().filter(|ch| !ch.is_whitespace()) {
      out
        .write_char(ch)
        .expect("a rendering without its whitespace fits the buffer it fit in");
    }
    out
  }
}

impl core::fmt::Write for Rendered {
  fn write_str(&mut self, s: &str) -> core::fmt::Result {
    let end = self.len + s.len();
    self
      .bytes
      .get_mut(self.len..end)
      .ok_or(core::fmt::Error)?
      .copy_from_slice(s.as_bytes());
    self.len = end;
    Ok(())
  }
}

/// Whether `value`'s compact or pretty `Debug` shows `marker`, as the text or as
/// the decimal list a derived `Debug` of the marker's bytes prints.
fn shows<T: core::fmt::Debug + ?Sized>(value: &T, marker: &str) -> bool {
  let list = Rendered::new(format_args!("{:?}", marker.as_bytes())).squeezed();
  let list = list.as_str().trim_start_matches('[').trim_end_matches(']');
  let renderings = [
    Rendered::new(format_args!("{value:?}")),
    Rendered::new(format_args!("{value:#?}")),
  ];
  renderings
    .iter()
    .any(|shown| shown.as_str().contains(marker) || shown.squeezed().as_str().contains(list))
}

// A transmit is the encoded frames the driver must write: a HEADERS block holds
// the literal field values of the message, and a DATA frame holds its payload.
// A driver logs a transmit with `{:?}` without meaning to leak either, so
// `Debug` shows the stream kind, the total length, the segment count and the
// FIN flag, and never a segment: not as text and not as the decimal list a
// derived `Debug` of a byte slice prints, compact or pretty.
#[test]
fn transmit_debug_prints_lengths_and_no_frame_bytes() {
  const HEADERS_FRAME: &[u8] = b"\x01\x0eHEADERS-MARKER";
  const DATA_HEADER: &[u8] = b"\x00\x0b";
  const DATA_BODY: &[u8] = b"BODY-MARKER";

  let headers = Transmit::new(StreamKind::OpenRequest, HEADERS_FRAME, true);
  let data = Transmit::with_segments(
    StreamKind::Existing(StreamId::new(2)),
    [DATA_HEADER, DATA_BODY],
    2,
    false,
  );

  // The control: each marker is in the bytes the transmit holds, and a derived
  // `Debug` of those bytes shows it, so the check below can fail.
  assert!(headers.bytes().ends_with(b"HEADERS-MARKER"));
  assert_eq!(data.segments().get(1), Some(&DATA_BODY));
  assert!(shows(headers.bytes(), "HEADERS-MARKER"));
  assert!(shows(data.segments(), "BODY-MARKER"));

  for (transmit, marker) in [(headers, "HEADERS-MARKER"), (data, "BODY-MARKER")] {
    assert!(!shows(&transmit, marker), "{transmit:?}");
  }
  assert_eq!(
    Rendered::new(format_args!("{headers:?}")).as_str(),
    Rendered::new(format_args!(
      "Transmit {{ kind: OpenRequest, len: {}, seg_count: 1, fin: true, .. }}",
      HEADERS_FRAME.len()
    ))
    .as_str()
  );
  assert_eq!(
    Rendered::new(format_args!("{data:?}")).as_str(),
    Rendered::new(format_args!(
      "Transmit {{ kind: Existing(StreamId(2)), len: {}, seg_count: 2, fin: false, .. }}",
      DATA_HEADER.len() + DATA_BODY.len()
    ))
    .as_str()
  );

  // A RESET_STREAM transmit carries no slice, so its length is nothing and its
  // kind says which stream and why.
  let reset = Transmit::new(
    StreamKind::ResetStream {
      id: StreamId::new(4),
      code: 0x010e,
    },
    &[],
    false,
  );
  assert_eq!(
    Rendered::new(format_args!("{reset:?}")).as_str(),
    "Transmit { kind: ResetStream { id: StreamId(4), code: 270 }, len: 0, seg_count: 1, fin: false, .. }"
  );
}

#[test]
fn origin_and_priority_update_events_are_compact_and_fallible() {
  use http_semantics::priority::Priority;

  assert_eq!(core::mem::size_of::<Event>(), 16);

  let info = OriginInfo::new(2, 40);
  assert_eq!(info.count(), 2);
  assert_eq!(info.encoded_len(), 40);
  assert!(!info.is_empty());
  assert!(OriginInfo::new(0, 0).is_empty());

  let ev = Event::Origin(info);
  assert!(ev.is_origin());
  assert_eq!(ev.try_unwrap_origin().ok(), Some(info));

  let prio = Priority::new(1, true).expect("valid priority");
  let req_upd = PriorityUpdate::for_request(StreamId::new(4), prio);
  assert!(req_upd.is_request());
  assert!(!req_upd.is_push());
  assert_eq!(req_upd.target(), PriorityTarget::Request(StreamId::new(4)));
  assert_eq!(req_upd.priority(), prio);

  let push_upd = PriorityUpdate::for_push(9, prio);
  assert!(push_upd.is_push());
  assert!(!push_upd.is_request());
  assert_eq!(push_upd.target(), PriorityTarget::Push(9));
  assert_eq!(push_upd.priority(), prio);

  let pev = Event::PriorityUpdate(req_upd);
  assert!(pev.is_priority_update());
  assert_eq!(pev.try_unwrap_priority_update().ok(), Some(req_upd));
}
