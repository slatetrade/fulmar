//! The QPACK static table (RFC 9204 Appendix A), 99 entries, index 0..=98.

use super::FieldTag;

mod generated;

/// Compile-time [`FieldTag`] for RFC 9204 Appendix A static entry `index`:
/// - `0`, `1`, `15..=28`, `63..=71`: pseudo-headers (`UNKNOWN`)
/// - `4`: `content-length: 0` (`UNKNOWN`, parsed by validator)
/// - `44..=54`: `content-type` (`CAPSULE_VALID_PAIR`)
/// - all remaining entries: valid regular fields with valid values (`PLAIN_VALID_PAIR`)
const fn static_tag_at(index: usize) -> FieldTag {
  match index {
    0 | 1 | 4 | 15..=28 | 63..=71 => FieldTag::UNKNOWN,
    44..=54 => FieldTag::CAPSULE_VALID_PAIR,
    _ => FieldTag::PLAIN_VALID_PAIR,
  }
}

/// Precomputed [`FieldTag`] lookup table for all 99 QPACK static entries.
#[rustfmt::skip]
const STATIC_TAGS: [FieldTag; 99] = [
  static_tag_at(0), static_tag_at(1), static_tag_at(2), static_tag_at(3), static_tag_at(4),
  static_tag_at(5), static_tag_at(6), static_tag_at(7), static_tag_at(8), static_tag_at(9),
  static_tag_at(10), static_tag_at(11), static_tag_at(12), static_tag_at(13), static_tag_at(14),
  static_tag_at(15), static_tag_at(16), static_tag_at(17), static_tag_at(18), static_tag_at(19),
  static_tag_at(20), static_tag_at(21), static_tag_at(22), static_tag_at(23), static_tag_at(24),
  static_tag_at(25), static_tag_at(26), static_tag_at(27), static_tag_at(28), static_tag_at(29),
  static_tag_at(30), static_tag_at(31), static_tag_at(32), static_tag_at(33), static_tag_at(34),
  static_tag_at(35), static_tag_at(36), static_tag_at(37), static_tag_at(38), static_tag_at(39),
  static_tag_at(40), static_tag_at(41), static_tag_at(42), static_tag_at(43), static_tag_at(44),
  static_tag_at(45), static_tag_at(46), static_tag_at(47), static_tag_at(48), static_tag_at(49),
  static_tag_at(50), static_tag_at(51), static_tag_at(52), static_tag_at(53), static_tag_at(54),
  static_tag_at(55), static_tag_at(56), static_tag_at(57), static_tag_at(58), static_tag_at(59),
  static_tag_at(60), static_tag_at(61), static_tag_at(62), static_tag_at(63), static_tag_at(64),
  static_tag_at(65), static_tag_at(66), static_tag_at(67), static_tag_at(68), static_tag_at(69),
  static_tag_at(70), static_tag_at(71), static_tag_at(72), static_tag_at(73), static_tag_at(74),
  static_tag_at(75), static_tag_at(76), static_tag_at(77), static_tag_at(78), static_tag_at(79),
  static_tag_at(80), static_tag_at(81), static_tag_at(82), static_tag_at(83), static_tag_at(84),
  static_tag_at(85), static_tag_at(86), static_tag_at(87), static_tag_at(88), static_tag_at(89),
  static_tag_at(90), static_tag_at(91), static_tag_at(92), static_tag_at(93), static_tag_at(94),
  static_tag_at(95), static_tag_at(96), static_tag_at(97), static_tag_at(98),
];

/// The static index whose `(name, value)` both match, if any.
///
/// Exposed only for the QPACK static-lookup benchmark; not a stable public API.
#[doc(hidden)]
#[inline]
pub fn find_name_value(name: &str, value: &str) -> Option<usize> {
  generated::find_name_value(name, value)
}

/// The first static index whose name matches, if any (for literal-with-name-ref).
///
/// Exposed only for the QPACK static-lookup benchmark; not a stable public API.
#[doc(hidden)]
#[inline]
pub fn find_name(name: &str) -> Option<usize> {
  generated::find_name(name)
}

/// Number of entries in the QPACK static table.
#[cfg(test)]
pub(crate) const STATIC_TABLE_LEN: usize = generated::STATIC_TABLE_LEN;

/// Returns the static-table `(name, value)` entry at `index`.
#[inline]
pub(crate) fn entry(index: usize) -> Option<(&'static str, &'static str)> {
  generated::entry(index)
}

/// Returns the pre-validated [`FieldTag`] for an indexed static-table entry.
#[inline]
pub(crate) fn tag(index: usize) -> FieldTag {
  STATIC_TAGS.get(index).copied().unwrap_or(FieldTag::UNKNOWN)
}

/// Returns the name-only pre-validated [`FieldTag`] for a literal field line
/// referencing static-table `index` by name.
#[inline]
pub(crate) fn name_tag(index: usize) -> FieldTag {
  tag(index).name_only()
}

#[cfg(test)]
mod tests {
  use super::{STATIC_TABLE_LEN, entry, find_name, find_name_value, name_tag, tag};

  #[test]
  fn name_value_lookup_matches_static_table() {
    for index in 0..STATIC_TABLE_LEN {
      let (name, value) = entry(index).expect("static table entry");
      assert_eq!(find_name_value(name, value), Some(index));
    }
  }

  #[test]
  fn name_lookup_returns_first_static_index() {
    for index in 0..STATIC_TABLE_LEN {
      let (name, _) = entry(index).expect("static table entry");
      let expected = (0..STATIC_TABLE_LEN)
        .position(|candidate| entry(candidate).is_some_and(|(n, _)| n == name));
      if expected == Some(index) {
        assert_eq!(find_name(name), Some(index));
      }
    }
  }

  #[test]
  fn static_tags_match_validator_classification() {
    for index in 0..STATIC_TABLE_LEN {
      let (name, value) = entry(index).expect("static table entry");
      let expected = crate::validate::classify_regular_field(name.as_bytes(), value.as_bytes());
      assert_eq!(
        tag(index),
        expected,
        "static tag mismatch at index {index} ({name}: {value})"
      );
      assert_eq!(name_tag(index), expected.name_only());
    }
  }
}
