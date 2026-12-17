use super::*;
use crate::debug_probe::{Rendered, assert_withholds_all};

#[test]
fn uri_error_displays_kind_and_offset() {
  let cases = [
    (UriErrorKind::Scheme, "invalid scheme at byte 0"),
    (UriErrorKind::Userinfo, "invalid userinfo at byte 0"),
    (UriErrorKind::Host, "invalid host at byte 0"),
    (UriErrorKind::IpLiteral, "invalid IP literal at byte 0"),
    (UriErrorKind::Port, "invalid port at byte 0"),
    (UriErrorKind::Path, "invalid path at byte 0"),
    (
      UriErrorKind::ColonInFirstSegment,
      "colon in the first segment of a relative-path reference at byte 0",
    ),
    (UriErrorKind::Query, "invalid query at byte 0"),
    (UriErrorKind::Fragment, "invalid fragment at byte 0"),
    (
      UriErrorKind::Percent,
      "malformed percent-encoding at byte 0",
    ),
  ];
  for (kind, want) in cases {
    let err = UriError::new(kind, 0);
    assert_eq!(err.kind(), kind);
    assert_eq!(err.at(), 0);
    let rendered = Rendered::new(format_args!("{err}"));
    assert_eq!(rendered.as_str(), want);
    let _: &dyn core::error::Error = &err;
  }
}

#[test]
fn buffer_too_small_displays_need_and_have() {
  let err = BufferTooSmall { need: 5, have: 4 };
  let rendered = Rendered::new(format_args!("{err}"));
  assert_eq!(rendered.as_str(), "output buffer too small: need 5, have 4");
  let _: &dyn core::error::Error = &err;
}

#[test]
fn uri_error_withholds_marker_bytes() {
  let input = "http://h/MARKER\x7f";
  let err = UriError::new(UriErrorKind::Path, 15);
  assert_withholds_all(&err, input.as_bytes(), &["MARKER"]);
  let disp = Rendered::new(format_args!("{err}"));
  assert!(!disp.as_str().contains("MARKER"));
}
