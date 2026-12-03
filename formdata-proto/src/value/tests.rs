// The static table an escape's byte is borrowed from, and the escapes each
// form reads at the front of a value's bytes.
//
// Every test here runs on every tier: the inputs are fixed arrays.

use super::*;

// Every byte value stands at its own index, so the chunk an escape decodes to
// is the byte the escape names.
#[test]
fn every_byte_value_stands_at_its_own_index() {
  for (index, byte) in BYTES.iter().enumerate() {
    assert_eq!(usize::from(*byte), index);
  }
}

// A `name*` value's `%XX` decodes to every byte, with its hex digits in either
// case; a quoted value decodes only `%22`, `%0D` and `%0A`, in uppercase, and
// the two escape pairs; and a token decodes nothing.
#[test]
fn each_form_reads_its_own_escapes() {
  const UPPER: &[u8; 16] = b"0123456789ABCDEF";
  const LOWER: &[u8; 16] = b"0123456789abcdef";
  for byte in 0..=u8::MAX {
    for digits in [UPPER, LOWER] {
      let escape = [
        b'%',
        digits[usize::from(byte >> 4)],
        digits[usize::from(byte & 0x0F)],
      ];
      assert_eq!(
        escape_at(ValueForm::Extended, &escape),
        Some((byte, 3)),
        "{}",
        escape.escape_ascii()
      );
      let quoted = match &escape {
        b"%22" => Some((b'"', 3)),
        b"%0D" => Some((b'\r', 3)),
        b"%0A" => Some((b'\n', 3)),
        _ => None,
      };
      assert_eq!(
        escape_at(ValueForm::Quoted, &escape),
        quoted,
        "{}",
        escape.escape_ascii()
      );
      assert_eq!(escape_at(ValueForm::Token, &escape), None);
    }
  }
  assert_eq!(escape_at(ValueForm::Quoted, b"\\\"x"), Some((b'"', 2)));
  assert_eq!(escape_at(ValueForm::Quoted, b"\\\\x"), Some((b'\\', 2)));
  assert_eq!(escape_at(ValueForm::Quoted, b"\\x"), None);
  assert_eq!(escape_at(ValueForm::Quoted, b"%2"), None);
  assert_eq!(escape_at(ValueForm::Extended, b"%2"), None);
  assert_eq!(escape_at(ValueForm::Extended, b"%G0"), None);
  assert_eq!(escape_at(ValueForm::Token, b"\\\""), None);
}
