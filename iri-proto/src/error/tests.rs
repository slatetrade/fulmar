use super::*;
use crate::debug_probe::{Rendered, assert_withholds_all};

#[test]
fn iri_error_displays_kind_and_offset() {
  let cases = [
    (IriErrorKind::MissingScheme, "missing scheme at byte 0"),
    (IriErrorKind::Scheme, "invalid scheme at byte 0"),
    (IriErrorKind::Userinfo, "invalid userinfo at byte 0"),
    (IriErrorKind::Host, "invalid host at byte 0"),
    (IriErrorKind::IpLiteral, "invalid IP literal at byte 0"),
    (IriErrorKind::Port, "invalid port at byte 0"),
    (IriErrorKind::Path, "invalid path at byte 0"),
    (
      IriErrorKind::ColonInFirstSegment,
      "colon in the first segment of a relative-path reference at byte 0",
    ),
    (IriErrorKind::Query, "invalid query at byte 0"),
    (IriErrorKind::Fragment, "invalid fragment at byte 0"),
    (
      IriErrorKind::Percent,
      "malformed percent-encoding at byte 0",
    ),
  ];
  for (kind, want) in cases {
    let err = IriError::new(kind, 0);
    assert_eq!(err.kind(), kind);
    assert_eq!(err.at(), 0);
    let rendered = Rendered::new(format_args!("{err}"));
    assert_eq!(rendered.as_str(), want);
    let _: &dyn core::error::Error = &err;
  }
}

#[test]
fn resolve_and_normalize_errors_display_and_source() {
  let small = BufferTooSmall { need: 12, have: 4 };

  let res_small = ResolveError::from(small);
  assert_eq!(
    Rendered::new(format_args!("{res_small}")).as_str(),
    "output buffer too small: need 12, have 4"
  );
  let res_small_dyn: &dyn core::error::Error = &res_small;
  assert!(res_small_dyn.source().is_some());

  let res_slash = ResolveError::AuthoritylessDoubleSlash;
  assert_eq!(
    Rendered::new(format_args!("{res_slash}")).as_str(),
    "resolved IRI without authority has a path beginning with //"
  );
  let res_slash_dyn: &dyn core::error::Error = &res_slash;
  assert!(res_slash_dyn.source().is_none());

  let norm_small = NormalizeError::from(small);
  assert_eq!(
    Rendered::new(format_args!("{norm_small}")).as_str(),
    "output buffer too small: need 12, have 4"
  );
  let norm_small_dyn: &dyn core::error::Error = &norm_small;
  assert!(norm_small_dyn.source().is_some());

  let norm_slash = NormalizeError::AuthoritylessDoubleSlash;
  assert_eq!(
    Rendered::new(format_args!("{norm_slash}")).as_str(),
    "normalized IRI without authority has a path beginning with //"
  );
  let norm_slash_dyn: &dyn core::error::Error = &norm_slash;
  assert!(norm_slash_dyn.source().is_none());
}

#[test]
fn iri_error_withholds_marker_bytes() {
  let input = "http://h/MARKER\x7f";
  let err = IriError::new(IriErrorKind::Path, 15);
  assert_withholds_all(&err, input.as_bytes(), &["MARKER"]);
  let disp = Rendered::new(format_args!("{err}"));
  assert!(!disp.as_str().contains("MARKER"));

  let res_err = ResolveError::AuthoritylessDoubleSlash;
  assert_withholds_all(&res_err, input.as_bytes(), &["MARKER"]);

  let norm_err = NormalizeError::AuthoritylessDoubleSlash;
  assert_withholds_all(&norm_err, input.as_bytes(), &["MARKER"]);
}
