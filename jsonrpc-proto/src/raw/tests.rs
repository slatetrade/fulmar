use super::*;

#[test]
fn eq_str_true() {
  assert!(RawStr::from_escaped("\\u0061b").eq_str("ab"));
  assert!(RawStr::from_escaped("a\\u0062").eq_str("ab"));
  assert!(RawStr::from_escaped("\\uD83D\\uDE00").eq_str("\u{1F600}"));
  assert!(RawStr::from_escaped("\\u00e9").eq_str("\u{00E9}"));
  assert!(RawStr::from_escaped("\\u00E9").eq_str("\u{00E9}"));
  assert!(RawStr::from_escaped("\\u0000").eq_str("\0"));
  assert!(RawStr::from_escaped("\\b\\f\\n\\r\\t").eq_str("\x08\x0c\n\r\t"));
  assert!(RawStr::from_escaped("a\\/b").eq_str("a/b"));
  assert!(RawStr::from_escaped("a\\\"b\\\\").eq_str("a\"b\\"));
}

#[test]
fn eq_str_false() {
  for raw in [
    "\\uD800",
    "\\uDC00",
    "\\uD800x",
    "\\uD800\\u0041",
    "\\uD800\\uD800",
  ] {
    let raw = RawStr::from_escaped(raw);
    for target in ["\u{FFFD}", "", "x", "A"] {
      assert!(
        !raw.eq_str(target),
        "{raw:?} unexpectedly matched {target:?}"
      );
    }
  }

  let ab = RawStr::from_escaped("ab");
  assert!(!ab.eq_str("abc"));
  assert!(!ab.eq_str("a"));
  assert!(!ab.eq_str(""));

  assert!(!RawStr::from_escaped("\\uD800\\n").eq_str("\n"));
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn to_str_lossy() {
  let plain = RawStr::from_escaped("ab").to_str_lossy();
  assert!(matches!(plain, Cow::Borrowed("ab")));

  let ascii = RawStr::from_escaped("\\u0061").to_str_lossy();
  assert!(matches!(ascii, Cow::Owned(ref s) if s == "a"));

  let lone_then_a = RawStr::from_escaped("\\uD800\\u0041").to_str_lossy();
  assert!(matches!(lone_then_a, Cow::Owned(ref s) if s == "\u{FFFD}A"));

  let controls = RawStr::from_escaped("\\b\\f\\n\\r\\t").to_str_lossy();
  assert!(matches!(controls, Cow::Owned(ref s) if s == "\x08\x0c\n\r\t"));
}

#[test]
fn raw_json_is_null_only_for_null() {
  assert!(RawJson::from_span("null").is_null());
  assert!(!RawJson::from_span("\"null\"").is_null());
  assert!(!RawJson::from_span("nul").is_null());
}

#[test]
fn debug_redacts_peer_bytes() {
  let marker = "PEER-MARKER";
  let raw_str = RawStr::from_escaped(marker);
  assert!(raw_str.as_str().contains(marker));
  crate::debug_probe::assert_withholds_all(&raw_str, raw_str.as_bytes(), &[marker]);

  let raw_json = RawJson::from_span("\"PEER-MARKER\"");
  assert!(raw_json.as_str().contains(marker));
  crate::debug_probe::assert_withholds_all(&raw_json, raw_json.as_bytes(), &[marker]);
}

#[cfg(any(feature = "std", feature = "alloc"))]
#[test]
fn debug_redacts_peer_bytes_buf() {
  let marker = "PEER-MARKER";
  let buf = RawJsonBuf::from(RawJson::from_span("\"PEER-MARKER\""));
  assert!(buf.as_raw().as_str().contains(marker));
  crate::debug_probe::assert_withholds_all(&buf, buf.as_raw().as_bytes(), &[marker]);
}
