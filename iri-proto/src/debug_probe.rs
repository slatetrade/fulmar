//! Test-only: formats a value into a fixed buffer, and says whether a marker
//! shows in what it printed.
//!
//! The `Debug` redaction tests share it. It allocates nothing, so they run on
//! the bare `no_std` tier with the rest of the crate's tests, where there is no
//! `String` to format into.

use core::fmt::{Debug, Write};

/// What one rendering may hold. A pretty-printed connection is a little over a
/// kilobyte, and a pretty-printed byte slice costs about nine bytes a byte.
const CAPACITY: usize = 8192;

/// A value's rendering, written into a fixed buffer.
pub(crate) struct Rendered {
  bytes: [u8; CAPACITY],
  len: usize,
}

impl Rendered {
  /// `args`, formatted. A rendering that outgrows the buffer panics, which a
  /// test reads as a fixture that is too large.
  pub(crate) fn new(args: core::fmt::Arguments<'_>) -> Self {
    let mut out = Self {
      bytes: [0; CAPACITY],
      len: 0,
    };
    core::fmt::write(&mut out, args).expect("the rendering fits the fixed buffer");
    out
  }

  /// `value`'s compact `Debug`.
  pub(crate) fn debug<T: Debug + ?Sized>(value: &T) -> Self {
    Self::new(format_args!("{value:?}"))
  }

  /// The rendering as text.
  pub(crate) fn as_str(&self) -> &str {
    core::str::from_utf8(&self.bytes[..self.len]).expect("a rendering is UTF-8")
  }

  /// This rendering with its whitespace removed. A decimal list is found in it
  /// whether `{:?}` wrote the list on one line or `{:#?}` wrote one element to a
  /// line.
  fn squeezed(&self) -> Self {
    let mut out = Self {
      bytes: [0; CAPACITY],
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

impl Write for Rendered {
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

/// Whether `value`'s compact or pretty `Debug` shows `marker`: as the text, or
/// as the decimal list a derived `Debug` of the marker's bytes prints
/// (`[72, 79, ...]`).
pub(crate) fn shows<T: Debug + ?Sized>(value: &T, marker: &str) -> bool {
  let list = Rendered::debug(marker.as_bytes()).squeezed();
  let list = list.as_str().trim_start_matches('[').trim_end_matches(']');
  let renderings = [
    Rendered::debug(value),
    Rendered::new(format_args!("{value:#?}")),
  ];
  renderings
    .iter()
    .any(|shown| shown.as_str().contains(marker) || shown.squeezed().as_str().contains(list))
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
  }

  #[test]
  fn assert_withholds_all_checks_the_input_and_passes_a_redacted_value() {
    struct Redacted;

    impl Debug for Redacted {
      fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Redacted").finish_non_exhaustive()
      }
    }

    assert!(contains(b"xx MARKER-1 xx", b"MARKER-1"));
    assert!(!contains(b"short", b"longer-needle"));
    assert_withholds_all(&Redacted, b"xx MARKER-1 xx", &["MARKER-1"]);
  }
}
