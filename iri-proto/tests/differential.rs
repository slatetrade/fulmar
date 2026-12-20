//! Exhaustive RFC 3987 differential corpora.
//!
//! Heavy exhaustive sweeps are marked `#[ignore]` and run in the dedicated
//! `iri-corpus` CI job (`cargo test -p iri-proto --release --test differential -- --ignored`).

use iri_proto::{Iri, IriError, IriErrorKind, validate};

/// Literal RFC 3987 §2.2 `ucschar` ranges (17 disjoint ranges).
const RFC3987_UCSCHAR_RANGES: [(u32, u32); 17] = [
  (0x00A0, 0xD7FF),
  (0xF900, 0xFDCF),
  (0xFDF0, 0xFFEF),
  (0x1_0000, 0x1_FFFD),
  (0x2_0000, 0x2_FFFD),
  (0x3_0000, 0x3_FFFD),
  (0x4_0000, 0x4_FFFD),
  (0x5_0000, 0x5_FFFD),
  (0x6_0000, 0x6_FFFD),
  (0x7_0000, 0x7_FFFD),
  (0x8_0000, 0x8_FFFD),
  (0x9_0000, 0x9_FFFD),
  (0xA_0000, 0xA_FFFD),
  (0xB_0000, 0xB_FFFD),
  (0xC_0000, 0xC_FFFD),
  (0xD_0000, 0xD_FFFD),
  (0xE_1000, 0xE_FFFD),
];

/// Literal RFC 3987 §2.2 `iprivate` ranges (3 disjoint ranges).
const RFC3987_IPRIVATE_RANGES: [(u32, u32); 3] = [
  (0xE000, 0xF8FF),
  (0xF_0000, 0xF_FFFD),
  (0x10_0000, 0x10_FFFD),
];

/// All 12 UAX #9 `Bidi_Control` scalars (RFC 3987 §4.1 + Unicode 6.3).
const BIDI_CONTROLS: [u32; 12] = [
  0x061C, 0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069,
];

fn oracle_ucschar(ch: char) -> bool {
  let cp = ch as u32;
  RFC3987_UCSCHAR_RANGES
    .iter()
    .any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

fn oracle_iprivate(ch: char) -> bool {
  let cp = ch as u32;
  RFC3987_IPRIVATE_RANGES
    .iter()
    .any(|&(lo, hi)| (lo..=hi).contains(&cp))
}

fn oracle_ascii_unreserved(b: u8) -> bool {
  b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
}

fn oracle_ascii_sub_delims(b: u8) -> bool {
  matches!(
    b,
    b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
  )
}

#[track_caller]
fn assert_err<T: core::fmt::Debug>(res: Result<T, IriError>, kind: IriErrorKind, at: usize) {
  let err = res.expect_err("expected Err");
  assert_eq!(err.kind(), kind, "error kind mismatch: {err}");
  assert_eq!(err.at(), at, "error offset mismatch: {err}");
}

#[test]
fn rfc3987_ucschar_and_iprivate_boundary_smoke() {
  for &(lo, hi) in &RFC3987_UCSCHAR_RANGES {
    for cp in [lo.saturating_sub(1), lo, hi, hi.saturating_add(1)] {
      if let Some(ch) = char::from_u32(cp) {
        assert_eq!(validate::is_ucschar(ch), oracle_ucschar(ch), "U+{cp:04X}");
      }
    }
  }
  for &(lo, hi) in &RFC3987_IPRIVATE_RANGES {
    for cp in [lo.saturating_sub(1), lo, hi, hi.saturating_add(1)] {
      if let Some(ch) = char::from_u32(cp) {
        assert_eq!(validate::is_iprivate(ch), oracle_iprivate(ch), "U+{cp:04X}");
      }
    }
  }
}

/// Exhaustive sweep across all 1,112,064 Unicode scalar values (`'\0'..=char::MAX`,
/// i.e. `0x11_0000` code points minus 2,048 UTF-16 surrogates) verifying `validate::*`
/// and `Iri::parse` across `ipath`, `iquery`, `ifragment`, `ireg-name`, and `iuserinfo`
/// against the literal RFC 3987 §2.2 tables.
#[test]
#[ignore = "exhaustive 1,112,064-scalar sweep; run via CI iri-corpus"]
fn exhaustive_unicode_scalar_classification() {
  let mut single = String::with_capacity(4);
  let mut path_iri = String::from("http://h/");
  let mut query_iri = String::from("http://h/?");
  let mut frag_iri = String::from("http://h/#");
  let mut host_iri = String::with_capacity(16);
  let mut user_iri = String::with_capacity(16);

  let mut count = 0u32;
  for ch in '\0'..=char::MAX {
    count += 1;
    let is_ucs = oracle_ucschar(ch);
    let is_priv = oracle_iprivate(ch);
    let is_bidi = BIDI_CONTROLS.contains(&(ch as u32));

    assert_eq!(
      validate::is_ucschar(ch),
      is_ucs,
      "is_ucschar U+{:04X}",
      ch as u32
    );
    assert_eq!(
      validate::is_iprivate(ch),
      is_priv,
      "is_iprivate U+{:04X}",
      ch as u32
    );
    assert_eq!(
      validate::is_bidi_format_char(ch),
      is_bidi,
      "is_bidi U+{:04X}",
      ch as u32
    );
    assert!(!(is_ucs && is_priv), "overlap at U+{:04X}", ch as u32);

    single.clear();
    single.push(ch);

    if ch.is_ascii() {
      let b = ch as u8;
      if b == b'%' {
        assert_err(validate::ipath(&single), IriErrorKind::Percent, 0);
        assert_err(validate::iquery(&single), IriErrorKind::Percent, 0);
        assert_err(validate::ifragment(&single), IriErrorKind::Percent, 0);
        assert_err(validate::ireg_name(&single), IriErrorKind::Percent, 0);
        assert_err(validate::iuserinfo(&single), IriErrorKind::Percent, 0);
      } else {
        let reg = oracle_ascii_unreserved(b) || oracle_ascii_sub_delims(b);
        let ui = reg || b == b':';
        let pchar = ui || b == b'@';
        let path_ok = pchar || b == b'/';
        let qf_ok = path_ok || b == b'?';

        assert_eq!(
          validate::ireg_name(&single).is_ok(),
          reg,
          "ireg_name {b:#04x}"
        );
        assert_eq!(
          validate::iuserinfo(&single).is_ok(),
          ui,
          "iuserinfo {b:#04x}"
        );
        assert_eq!(validate::ipath(&single).is_ok(), path_ok, "ipath {b:#04x}");
        assert_eq!(validate::iquery(&single).is_ok(), qf_ok, "iquery {b:#04x}");
        assert_eq!(
          validate::ifragment(&single).is_ok(),
          qf_ok,
          "ifragment {b:#04x}"
        );
      }
      continue;
    }

    // Non-ASCII scalar: RFC 3987 §2.1 guarantees no non-ASCII char is a delimiter.
    if is_ucs {
      assert_eq!(validate::ipath(&single), Ok(()));
      assert_eq!(validate::iquery(&single), Ok(()));
      assert_eq!(validate::ifragment(&single), Ok(()));
      assert_eq!(validate::ireg_name(&single), Ok(()));
      assert_eq!(validate::iuserinfo(&single), Ok(()));
    } else if is_priv {
      assert_err(validate::ipath(&single), IriErrorKind::Path, 0);
      assert_eq!(validate::iquery(&single), Ok(()));
      assert_err(validate::ifragment(&single), IriErrorKind::Fragment, 0);
      assert_err(validate::ireg_name(&single), IriErrorKind::Host, 0);
      assert_err(validate::iuserinfo(&single), IriErrorKind::Userinfo, 0);
    } else {
      assert_err(validate::ipath(&single), IriErrorKind::Path, 0);
      assert_err(validate::iquery(&single), IriErrorKind::Query, 0);
      assert_err(validate::ifragment(&single), IriErrorKind::Fragment, 0);
      assert_err(validate::ireg_name(&single), IriErrorKind::Host, 0);
      assert_err(validate::iuserinfo(&single), IriErrorKind::Userinfo, 0);
    }

    // Full `Iri::parse` in every component (exact error kind + byte offset).
    path_iri.truncate(9);
    path_iri.push(ch);
    match Iri::parse(&path_iri) {
      Ok(parsed) => {
        assert!(is_ucs, "unexpected Ok in ipath for U+{:04X}", ch as u32);
        assert!(!parsed.is_ascii());
        assert_eq!(parsed.has_bidi_format_chars(), is_bidi);
      }
      Err(err) => {
        assert!(
          !is_ucs,
          "unexpected Err in ipath for U+{:04X}: {err}",
          ch as u32
        );
        assert_eq!(err.kind(), IriErrorKind::Path);
        assert_eq!(err.at(), 9);
      }
    }

    query_iri.truncate(10);
    query_iri.push(ch);
    match Iri::parse(&query_iri) {
      Ok(parsed) => {
        assert!(
          is_ucs || is_priv,
          "unexpected Ok in iquery for U+{:04X}",
          ch as u32
        );
        assert!(!parsed.is_ascii());
        assert_eq!(parsed.has_bidi_format_chars(), is_bidi);
      }
      Err(err) => {
        assert!(
          !(is_ucs || is_priv),
          "unexpected Err in iquery for U+{:04X}: {err}",
          ch as u32
        );
        assert_eq!(err.kind(), IriErrorKind::Query);
        assert_eq!(err.at(), 10);
      }
    }

    frag_iri.truncate(10);
    frag_iri.push(ch);
    match Iri::parse(&frag_iri) {
      Ok(parsed) => {
        assert!(is_ucs, "unexpected Ok in ifragment for U+{:04X}", ch as u32);
        assert!(!parsed.is_ascii());
      }
      Err(err) => {
        assert!(
          !is_ucs,
          "unexpected Err in ifragment for U+{:04X}: {err}",
          ch as u32
        );
        assert_eq!(err.kind(), IriErrorKind::Fragment);
        assert_eq!(err.at(), 10);
      }
    }

    host_iri.clear();
    host_iri.push_str("http://");
    host_iri.push(ch);
    host_iri.push('/');
    match Iri::parse(&host_iri) {
      Ok(parsed) => {
        assert!(is_ucs, "unexpected Ok in ireg-name for U+{:04X}", ch as u32);
        assert!(!parsed.is_ascii());
      }
      Err(err) => {
        assert!(
          !is_ucs,
          "unexpected Err in ireg-name for U+{:04X}: {err}",
          ch as u32
        );
        assert_eq!(err.kind(), IriErrorKind::Host);
        assert_eq!(err.at(), 7);
      }
    }

    user_iri.clear();
    user_iri.push_str("http://");
    user_iri.push(ch);
    user_iri.push_str("@h/");
    match Iri::parse(&user_iri) {
      Ok(parsed) => {
        assert!(is_ucs, "unexpected Ok in iuserinfo for U+{:04X}", ch as u32);
        assert!(!parsed.is_ascii());
      }
      Err(err) => {
        assert!(
          !is_ucs,
          "unexpected Err in iuserinfo for U+{:04X}: {err}",
          ch as u32
        );
        assert_eq!(err.kind(), IriErrorKind::Userinfo);
        assert_eq!(err.at(), 7);
      }
    }
  }
  // Total Unicode scalar values: 0x11_0000 code points minus 0x800 UTF-16 surrogates.
  assert_eq!(count, 0x11_0000 - 0x800);
}
