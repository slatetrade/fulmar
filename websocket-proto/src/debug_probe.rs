//! Test-only: says whether a marker shows in what a value's `Debug` prints.
//!
//! The `Debug` redaction tests share it. It is gated on `std` with the rest of
//! this crate's tests, so it formats into a `String`.

use core::fmt::Debug;

/// `text` with its whitespace removed. A decimal list is found in it whether
/// `{:?}` wrote the list on one line or `{:#?}` wrote one element to a line.
fn squeezed(text: &str) -> String {
  text.chars().filter(|ch| !ch.is_whitespace()).collect()
}

/// Whether `value`'s compact or pretty `Debug` shows `bytes`: as text, when they
/// are text, or as the decimal list a derived `Debug` of them prints
/// (`[72, 79, ...]`).
pub(crate) fn shows_bytes<T: Debug + ?Sized>(value: &T, bytes: &[u8]) -> bool {
  let list = squeezed(&format!("{bytes:?}"));
  let list = list.trim_start_matches('[').trim_end_matches(']');
  let text = core::str::from_utf8(bytes).ok();
  [format!("{value:?}"), format!("{value:#?}")]
    .iter()
    .any(|shown| text.is_some_and(|text| shown.contains(text)) || squeezed(shown).contains(list))
}

/// [`shows_bytes`] for a marker written as text.
pub(crate) fn shows<T: Debug + ?Sized>(value: &T, marker: &str) -> bool {
  shows_bytes(value, marker.as_bytes())
}

/// Whether `needle` occurs in `haystack`. `needle` is never empty.
pub(crate) fn contains(haystack: &[u8], needle: &[u8]) -> bool {
  haystack
    .windows(needle.len())
    .any(|window| window == needle)
}

/// The whole redaction check, for one value and the input its markers came
/// from.
///
/// For each marker: the input holds it, so the marker is there to be found; a
/// derived `Debug` of the input would show it, so this check can see it when it
/// is there; and `value`'s `Debug`, compact and pretty, does not show it.
#[track_caller]
pub(crate) fn assert_withholds_all<T: Debug + ?Sized>(value: &T, input: &[u8], markers: &[&str]) {
  for &marker in markers {
    assert!(
      contains(input, marker.as_bytes()),
      "{marker} is not in the input"
    );
    assert!(
      shows(input, marker),
      "{marker} is in the input and the check cannot see it"
    );
    assert!(
      !shows(value, marker),
      "{marker} is in the Debug output: {value:?}"
    );
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  // The check has to be able to fail. It sees a marker printed as text, printed
  // as the decimal list a derived `Debug` of its bytes writes, and printed in the
  // pretty form alone as either; and it does not see one that is not there.
  #[test]
  fn the_probe_sees_a_marker_in_either_spelling_and_in_either_mode() {
    /// Prints the marker as text under `{:#?}` and nowhere else.
    struct PrettyText;

    impl Debug for PrettyText {
      fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(if f.alternate() { "MARKER-1" } else { "fine" })
      }
    }

    /// Prints the marker as a decimal list under `{:#?}` and nowhere else.
    struct PrettyList;

    impl Debug for PrettyList {
      fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        if f.alternate() {
          Debug::fmt(b"MARKER-1".as_slice(), f)
        } else {
          f.write_str("fine")
        }
      }
    }

    assert!(shows("xx MARKER-1 xx", "MARKER-1"));
    assert!(shows(b"xx MARKER-1 xx".as_slice(), "MARKER-1"));
    assert!(shows(&PrettyText, "MARKER-1"));
    assert!(shows(&PrettyList, "MARKER-1"));
    assert!(!shows("something else", "MARKER-1"));
    assert!(!shows(&[1u8, 2, 3], "MARKER-1"));
    // Bytes that are not text are found as the decimal list alone.
    assert!(shows_bytes(
      &[0xFFu8, 0x37, 0xFA, 0x21].as_slice(),
      &[0x37, 0xFA]
    ));
    assert!(!shows_bytes(
      &[0xFFu8, 0x37, 0xFA, 0x21].as_slice(),
      &[0x37, 0x21]
    ));
  }
}
