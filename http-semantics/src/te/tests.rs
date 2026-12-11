use super::*;

/// Folds `lines` into one value, in wire order, the way a sender's walk pushes
/// them.
fn sent(lines: &[&[u8]]) -> SenderTe {
  let mut te = SenderTe::new();
  for line in lines {
    te.push(line);
  }
  te
}

// RFC 9112 §7.4's three examples of TE use, and the shapes each rule leaves a
// sender: the keyword bare and in any case, §12.4.2's weight in either case and
// at both ends of `qvalue`, a weight behind the parameters it follows, a quoted
// parameter value — on one field line or across RFC 9110 §5.2's join — and the
// OWS around a `;`, which is not the BWS around an `=`.
#[test]
fn what_a_sender_may_write_passes() {
  for lines in [
    &[b"deflate".as_slice()][..],
    &[b""],
    &[b"trailers, deflate;q=0.5"],
    &[b"Trailers"],
    &[b"deflate;Q=0.5"],
    &[b"deflate;q=0"],
    &[b"deflate;q=0."],
    &[b"deflate;q=0.001"],
    &[b"deflate;q=1"],
    &[b"deflate;q=1.000"],
    &[b"gzip;level=1;q=0.5"],
    &[b"gzip;p=\"a b\""],
    &[b"gzip;p=\"a, b\";q=0.5"],
    &[b"gzip ; q=0.5"],
    &[b"gzip; level=1"],
    &[b"gzip;p=\"a", b"b\";q=0.5"],
    &[b"gzip", b"deflate"],
  ] {
    let te = sent(lines);
    assert_eq!(te.fault(), None, "{lines:?}");
    assert!(!te.stray_comma(), "{lines:?}");
  }
}

// Each sender rule, against the shapes that break it: more than three decimals,
// a weight outside 0 through 1, a quoted or missing weight, `trailers` with a
// weight or a parameter, the BWS on either side of an `=`, a parameter or a
// second weight behind the weight — and the shapes that are no `#t-codings` at
// all, which keep the one fault they always had.
#[test]
fn each_rule_refuses_the_shape_that_breaks_it() {
  for (lines, expected) in [
    (&[b"deflate;Q=0.1234".as_slice()][..], TeError::NotAQvalue),
    (&[b"deflate;q=1.5"], TeError::NotAQvalue),
    (&[b"deflate;q=2"], TeError::NotAQvalue),
    (&[b"deflate;q=\"0.5\""], TeError::NotAQvalue),
    (&[b"deflate;q="], TeError::NotAQvalue),
    (&[b"trailers;q=0.5"], TeError::TrailersNotBare),
    (&[b"trailers;x=y"], TeError::TrailersNotBare),
    (&[b"TRAILERS ;q=1"], TeError::TrailersNotBare),
    (&[b"example;mode = fast"], TeError::BadWhitespace),
    (&[b"example;mode= fast"], TeError::BadWhitespace),
    (&[b"example;mode =fast"], TeError::BadWhitespace),
    (&[b"example;mode=\t\"fast\""], TeError::BadWhitespace),
    (&[b"deflate;q =0.5"], TeError::BadWhitespace),
    (&[b"deflate;q=0.5;level=1"], TeError::WeightNotLast),
    (&[b"deflate;q=0.5;q=0.7"], TeError::WeightNotLast),
    (&[b"gzip;"], TeError::Malformed),
    (&[b"gzip;p"], TeError::Malformed),
    (&[b"gzip;p="], TeError::Malformed),
    (&[b"gzip;p ="], TeError::Malformed),
    (&[b"gzip deflate"], TeError::Malformed),
    (&[b"gzip;p=\"a"], TeError::Malformed),
    (&[b"gzip=1"], TeError::Malformed),
    (&[b"@"], TeError::Malformed),
  ] {
    let te = sent(lines);
    assert_eq!(te.fault(), Some(expected), "{lines:?}");
    // A refused value states nothing else: no element boundary and no coding.
    assert!(!te.stray_comma(), "{lines:?}");
    assert!(!te.names_chunked(), "{lines:?}");
  }
}

// RFC 9110 §5.2 joins the field lines into ONE value, so a quoted parameter
// value may continue on the next line — and every rule holds behind that join
// as it does in front of it, a fault on a later line included.
#[test]
fn every_rule_holds_behind_the_join() {
  for (lines, expected) in [
    (
      &[b"gzip;p=\"a".as_slice(), b"\";q=0.1234"][..],
      TeError::NotAQvalue,
    ),
    (&[b"gzip;p=\"a", b"\";x = y"], TeError::BadWhitespace),
    (&[b"gzip;p=\"a", b"\";q=0.5;x=y"], TeError::WeightNotLast),
    (&[b"gzip;p=\"a", b"\" ;"], TeError::Malformed),
    (&[b"deflate", b"trailers;q=1"], TeError::TrailersNotBare),
    (&[b"deflate", b"gzip;"], TeError::Malformed),
  ] {
    assert_eq!(sent(lines).fault(), Some(expected), "{lines:?}");
  }
  // The first fault is the one reported, and nothing behind it is read.
  assert_eq!(
    sent(&[b"trailers;q=1, gzip;q=0.1234"]).fault(),
    Some(TeError::TrailersNotBare)
  );
}

// RFC 9110 §5.6.1.1 forbids a sender an empty list element: a comma at either
// end, two in a row, or the one §5.2's join puts beside an empty line. The
// empty VALUE is not one — §5.6.1.1 writes a sender's list as `[ 1#element ]`,
// and RFC 9112 §7.4 prints `TE:` among its examples — and a value with a fault
// reports the fault rather than a boundary.
#[test]
fn an_empty_element_is_a_stray_comma_and_the_empty_value_is_not() {
  for lines in [
    &[b",".as_slice()][..],
    &[b",gzip"],
    &[b"gzip,"],
    &[b"gzip,,deflate"],
    &[b"gzip, ,deflate"],
    &[b"gzip", b""],
    &[b"", b"gzip"],
    &[b"", b""],
  ] {
    let te = sent(lines);
    assert_eq!(te.fault(), None, "{lines:?}");
    assert!(te.stray_comma(), "{lines:?}");
  }
  for lines in [
    &[b"".as_slice()][..],
    &[b" \t"],
    &[b"gzip", b"deflate"],
    &[b"gzip;p=\"a", b"b\""],
  ] {
    let te = sent(lines);
    assert_eq!(te.fault(), None, "{lines:?}");
    assert!(!te.stray_comma(), "{lines:?}");
  }
  let te = sent(&[b",gzip deflate"]);
  assert_eq!(te.fault(), Some(TeError::Malformed));
  assert!(!te.stray_comma());
  // No field at all states neither.
  assert_eq!(SenderTe::new().fault(), None);
  assert!(!SenderTe::new().stray_comma());
}

// `chunked` is a member's NAME, compared without regard to case: not a
// parameter value, not a quoted string's content however the field lines cut
// it, and nothing at all from a value with a fault.
#[test]
fn chunked_is_named_by_a_member_alone() {
  for named in [
    &[b"chunked".as_slice()][..],
    &[b"Chunked;q=0.5"],
    &[b"trailers, deflate, CHUNKED"],
    &[b"gzip", b"chunked"],
    &[b"gzip;p=\"a\"", b"chunked"],
    &[b"chunked;p=\"a", b"b\""],
  ] {
    assert!(sent(named).names_chunked(), "{named:?}");
  }
  for unnamed in [
    &[b"".as_slice()][..],
    &[b"trailers, deflate;q=0.5"],
    &[b"gzip;p=chunked"],
    &[b"gzip;p=\"a, chunked\""],
    &[b"gzip;p=\"a", b"chunked\""],
    &[b"chunked, @"],
    &[b"chunked;p=\"a"],
    &[b"chunked;q=0.5;x=y"],
  ] {
    assert!(!sent(unnamed).names_chunked(), "{unnamed:?}");
  }
}
