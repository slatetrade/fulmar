//! Exhaustive RFC 3987 differential corpora.
//!
//! Heavy exhaustive sweeps are marked `#[ignore]` and run in the dedicated
//! `iri-corpus` CI job (`cargo test -p iri-proto --release --test differential -- --ignored`).

use iri_proto::{
  Iri, IriError, IriErrorKind, IriHost, IriRef, NormalizeError, NormalizeMode, ResolveError, uri,
  validate,
};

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

/// Independent literal RFC 3987 §3.2 oracle using `core::str::from_utf8` and
/// the literal §2.2 / §4.1 scalar range tables.
fn oracle_uri_component_to_iri(comp: &str, allow_iprivate: bool) -> String {
  let bytes = comp.as_bytes();
  let mut out = String::with_capacity(comp.len());
  let mut i = 0;
  while i < bytes.len() {
    if bytes[i] != b'%' {
      out.push(bytes[i] as char);
      i += 1;
      continue;
    }
    // Collect a contiguous run of %XX triplets.
    let mut octets = Vec::new();
    while i + 2 < bytes.len() && bytes[i] == b'%' {
      let hi = (bytes[i + 1] as char).to_digit(16).expect("valid hex");
      let lo = (bytes[i + 2] as char).to_digit(16).expect("valid hex");
      octets.push(((hi << 4) | lo) as u8);
      i += 3;
    }
    let mut k = 0;
    while k < octets.len() {
      let b0 = octets[k];
      if b0 < 0x80 {
        if oracle_ascii_unreserved(b0) {
          out.push(b0 as char);
        } else {
          out.push_str(&format!("%{b0:02X}"));
        }
        k += 1;
        continue;
      }
      // Try 2, 3, 4-byte strictly legal UTF-8 via stdlib `from_utf8`.
      let mut decoded = None;
      for len in 2..=4 {
        if k + len <= octets.len()
          && let Ok(s) = core::str::from_utf8(&octets[k..k + len])
        {
          let mut chars = s.chars();
          if let (Some(ch), None) = (chars.next(), chars.next()) {
            decoded = Some((ch, len));
            break;
          }
        }
      }
      if let Some((ch, len)) = decoded {
        let allowed = (oracle_ucschar(ch) && !BIDI_CONTROLS.contains(&(ch as u32)))
          || (allow_iprivate && oracle_iprivate(ch));
        if allowed {
          out.push(ch);
        } else {
          for &b in &octets[k..k + len] {
            out.push_str(&format!("%{b:02X}"));
          }
        }
        k += len;
      } else {
        out.push_str(&format!("%{b0:02X}"));
        k += 1;
      }
    }
  }
  out
}

fn check_uri_to_iri_case(uri_str: &str, expected_iri: &str) {
  let u = uri::Uri::parse(uri_str).expect("corpus URI must be valid RFC 3986");
  let need = Iri::from_uri_len(u);
  assert_eq!(
    need,
    expected_iri.len(),
    "from_uri_len mismatch for {uri_str}"
  );

  let mut buf = vec![0u8; need];
  let iri = Iri::from_uri_into(u, &mut buf).expect("from_uri_into fits exact buffer");
  assert_eq!(
    iri.as_str(),
    expected_iri,
    "from_uri_into mismatch for {uri_str}"
  );
  assert!(!iri.has_bidi_format_chars(), "bidi leaked for {uri_str}");

  // Zero-reparse parity: freshly parsed `Iri` must agree on every component.
  let reparsed = Iri::parse(iri.as_str()).expect("converted IRI must be valid RFC 3987");
  assert_eq!(iri.scheme(), reparsed.scheme());
  assert_eq!(iri.authority(), reparsed.authority());
  assert_eq!(
    iri.authority().map(|a| a.host()),
    reparsed.authority().map(|a| a.host())
  );
  assert_eq!(iri.path(), reparsed.path());
  assert_eq!(iri.query(), reparsed.query());
  assert_eq!(iri.fragment(), reparsed.fragment());
  assert_eq!(iri.is_ascii(), reparsed.is_ascii());

  // RFC 3987 §3.1 round-trip: mapping back to URI produces valid RFC 3986 URI,
  // and converting THAT URI back to IRI is strictly idempotent.
  let uri_need = iri.uri_len();
  let mut rt_uri_buf = vec![0u8; uri_need];
  let rt_uri = iri
    .to_uri_into(&mut rt_uri_buf)
    .expect("to_uri_into succeeds");
  assert_eq!(iri.to_uri().to_string(), rt_uri.as_str());

  let mut rt_iri_buf = vec![0u8; Iri::from_uri_len(rt_uri)];
  let rt_iri = Iri::from_uri_into(rt_uri, &mut rt_iri_buf).expect("round-trip from_uri_into");
  assert_eq!(
    rt_iri.as_str(),
    expected_iri,
    "round-trip drift for {uri_str}"
  );

  // IriRef parity.
  let ur: uri::UriRef<'_> = u.into();
  let mut ref_buf = vec![0u8; IriRef::from_uri_len(ur)];
  let iref = IriRef::from_uri_into(ur, &mut ref_buf).expect("IriRef::from_uri_into");
  assert_eq!(iref.as_str(), expected_iri);

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  {
    assert_eq!(Iri::from_uri_string(u), expected_iri);
    assert_eq!(Iri::from_uri_cow(u).as_ref(), expected_iri);
    assert_eq!(iri.to_uri_string(), rt_uri.as_str());
    assert_eq!(iri.to_uri_cow().as_ref(), rt_uri.as_str());
  }
}

/// Exhaustive RFC 3987 §3.2 UTF-8 boundary, overlong, surrogate, `ucschar`/`iprivate`,
/// bidi-control, adversarial stream, and §3.1 round-trip corpus.
#[test]
#[ignore = "exhaustive UTF-8 §3.2 boundary and round-trip sweep; run via CI iri-corpus"]
fn exhaustive_uri_to_iri_utf8_and_roundtrip() {
  // 1. All 256 single-byte escapes (uppercase and lowercase) across path & query.
  for b in 0u8..=u8::MAX {
    for pct in [format!("%{b:02X}"), format!("%{b:02x}")] {
      let p_uri = format!("http://example.com/{pct}");
      let p_want = format!(
        "http://example.com/{}",
        oracle_uri_component_to_iri(&pct, false)
      );
      check_uri_to_iri_case(&p_uri, &p_want);

      let q_uri = format!("http://example.com/?{pct}");
      let q_want = format!(
        "http://example.com/?{}",
        oracle_uri_component_to_iri(&pct, true)
      );
      check_uri_to_iri_case(&q_uri, &q_want);
    }
  }

  // 2. All 2-byte candidate lead bytes (0xC0..=0xDF) x key second bytes (including
  //    all overlongs, C1 controls 0x80..=0x9F, and non-continuation bytes).
  let second_bytes: [u8; 16] = [
    0x00, 0x2F, 0x41, 0x7F, 0x80, 0x81, 0x8F, 0x90, 0x9F, 0xA0, 0xA9, 0xAF, 0xBF, 0xC0, 0xC3, 0xFF,
  ];
  for b0 in 0xC0u8..=0xDFu8 {
    for &b1 in &second_bytes {
      let comp = format!("%{b0:02X}%{b1:02x}");
      let uri_str = format!("http://example.com/{comp}");
      let want = format!(
        "http://example.com/{}",
        oracle_uri_component_to_iri(&comp, false)
      );
      check_uri_to_iri_case(&uri_str, &want);
    }
  }

  // 3. 3-byte overlongs, UTF-16 surrogates (U+D800..=U+DFFF), and boundary scalars.
  for (b0, b1, b2) in [
    (0xE0u8, 0x80u8, 0x80u8), // overlong NUL
    (0xE0, 0x80, 0xAF),       // overlong '/'
    (0xE0, 0x9F, 0xBF),       // max overlong 3-byte
    (0xE0, 0xA0, 0x80),       // min valid 3-byte U+0800
    (0xED, 0x9F, 0xBF),       // U+D7FF (last valid before surrogates)
    (0xED, 0xA0, 0x80),       // U+D800 (first surrogate)
    (0xED, 0xAF, 0xBF),       // U+DBFF (high surrogate end)
    (0xED, 0xB0, 0x80),       // U+DC00 (low surrogate start)
    (0xED, 0xBF, 0xBF),       // U+DFFF (last surrogate)
    (0xEE, 0x80, 0x80),       // U+E000 (iprivate start)
    (0xEF, 0xA3, 0xBF),       // U+F8FF (iprivate end)
    (0xEF, 0xA4, 0x80),       // U+F900 (ucschar range 2 start)
    (0xEF, 0xB7, 0x8F),       // U+FDCF (ucschar range 2 end)
    (0xEF, 0xB7, 0x90),       // U+FDD0 (noncharacter)
    (0xEF, 0xB7, 0xAF),       // U+FDEF (noncharacter)
    (0xEF, 0xB7, 0xB0),       // U+FDF0 (ucschar range 3 start)
    (0xEF, 0xBF, 0xAF),       // U+FFEF (ucschar range 3 end)
    (0xEF, 0xBF, 0xB0),       // U+FFF0 (special)
    (0xEF, 0xBF, 0xBD),       // U+FFFD (replacement char)
    (0xEF, 0xBF, 0xBE),       // U+FFFE (noncharacter)
    (0xEF, 0xBF, 0xBF),       // U+FFFF (noncharacter)
  ] {
    let comp = format!("%{b0:02x}%{b1:02X}%{b2:02x}");
    for (prefix, allow_priv) in [
      ("http://example.com/", false),
      ("http://example.com/?", true),
      ("http://example.com/#", false),
      ("http://", false),
    ] {
      let suffix = if prefix == "http://" { "/" } else { "" };
      let uri_str = format!("{prefix}{comp}{suffix}");
      let want = format!(
        "{prefix}{}{suffix}",
        oracle_uri_component_to_iri(&comp, allow_priv)
      );
      check_uri_to_iri_case(&uri_str, &want);
    }
  }

  // 4. 4-byte overlongs, >U+10FFFF, and every RFC 3987 §2.2 plane boundary +-1.
  for (b0, b1, b2, b3) in [
    (0xF0u8, 0x80u8, 0x80u8, 0x80u8), // overlong NUL
    (0xF0, 0x80, 0x80, 0xAF),         // overlong '/'
    (0xF0, 0x8F, 0xBF, 0xBF),         // max overlong 4-byte
    (0xF0, 0x90, 0x80, 0x80),         // U+10000
    (0xF4, 0x8F, 0xBF, 0xBD),         // U+10FFFD (iprivate max)
    (0xF4, 0x8F, 0xBF, 0xBE),         // U+10FFFE (noncharacter)
    (0xF4, 0x8F, 0xBF, 0xBF),         // U+10FFFF (noncharacter)
    (0xF4, 0x90, 0x80, 0x80),         // > U+10FFFF
    (0xF5, 0x80, 0x80, 0x80),         // invalid 4-byte lead
  ] {
    let comp = format!("%{b0:02X}%{b1:02x}%{b2:02X}%{b3:02x}");
    for (prefix, allow_priv) in [
      ("http://example.com/", false),
      ("http://example.com/?", true),
      ("http://example.com/#", false),
    ] {
      let uri_str = format!("{prefix}{comp}");
      let want = format!("{prefix}{}", oracle_uri_component_to_iri(&comp, allow_priv));
      check_uri_to_iri_case(&uri_str, &want);
    }
  }

  // 5. All 17 ucschar and 3 iprivate ranges' +-1 boundaries + all 12 bidi controls.
  let mut boundary_cps: Vec<u32> = Vec::new();
  for &(lo, hi) in RFC3987_UCSCHAR_RANGES
    .iter()
    .chain(RFC3987_IPRIVATE_RANGES.iter())
  {
    for cp in [lo.saturating_sub(1), lo, hi, hi.saturating_add(1)] {
      boundary_cps.push(cp);
    }
  }
  boundary_cps.extend_from_slice(&BIDI_CONTROLS);

  for cp in boundary_cps {
    let Some(ch) = char::from_u32(cp) else {
      continue;
    };
    let mut utf8 = [0u8; 4];
    let encoded = ch.encode_utf8(&mut utf8);
    let mut comp = String::new();
    for &b in encoded.as_bytes() {
      comp.push_str(&format!("%{b:02x}"));
    }
    for (prefix, allow_priv) in [
      ("http://example.com/", false),
      ("http://example.com/?", true),
      ("http://example.com/#", false),
      ("http://", false),
    ] {
      let suffix = if prefix == "http://" { "@h/" } else { "" };
      let uri_str = format!("{prefix}{comp}{suffix}");
      let want = format!(
        "{prefix}{}{suffix}",
        oracle_uri_component_to_iri(&comp, allow_priv)
      );
      check_uri_to_iri_case(&uri_str, &want);
    }
  }

  // 6. Adversarial streams (zero-backtracking, truncation, mixed literal/encoded,
  //    and percent-encoded IPv4 host reclassification).
  let adversarial = [
    "%C3%C3%A9",
    "%C3%C3%C3%A9",
    "%E0%80%C3%A9",
    "%E2%80%C3%A9",
    "%F0%90%8C%C3%A9",
    "%F0%90%C3%A9",
    "%C0%AF..",
    "%ED%A0%80%C3%A9",
    "%C3a%C3%A9",
    "%E2%80a%C3%A9",
    "%F0%90%8Ca%F0%90%8C%80",
    "%80%80%C3%A9",
    "%FF%FE%C3%A9",
    "%e2%80%ae%C3%A9%e2%81%a6%d8%9c",
    "%EE%80%80%C3%A9%F3%B0%80%80%F4%8F%BF%BD",
    "%7e%2d%2e%5f%30%39%41%5a%61%7a%2f%3f%23%25%20",
    "r%E9sum%E9%C3%A9",
    "%C3%A9%E2%80%AE%C3%BC",
  ];
  for comp in adversarial {
    for (prefix, allow_priv) in [
      ("http://example.com/", false),
      ("http://example.com/?", true),
      ("http://example.com/#", false),
    ] {
      let uri_str = format!("{prefix}{comp}");
      let want = format!("{prefix}{}", oracle_uri_component_to_iri(comp, allow_priv));
      check_uri_to_iri_case(&uri_str, &want);
    }
  }

  // Percent-encoded IPv4 reclassification check.
  let ipv4_uri = uri::Uri::parse("http://%31%39%32%2e%30%2e%32%2e%31:80/").unwrap();
  let mut buf = [0u8; 64];
  let ipv4_iri = Iri::from_uri_into(ipv4_uri, &mut buf).unwrap();
  assert_eq!(ipv4_iri.as_str(), "http://192.0.2.1:80/");
  assert_eq!(
    ipv4_iri.authority().unwrap().host(),
    IriHost::Ipv4("192.0.2.1")
  );
  assert!(ipv4_iri.is_ascii());
}

/// Independent literal RFC 3986 §5.2.4 `remove_dot_segments` reference oracle.
fn oracle_remove_dot_segments(input: &str) -> String {
  let mut inp = input.to_string();
  let mut out = String::new();
  while !inp.is_empty() {
    if let Some(rest) = inp.strip_prefix("../") {
      inp = rest.to_string();
    } else if let Some(rest) = inp.strip_prefix("./") {
      inp = rest.to_string();
    } else if let Some(rest) = inp.strip_prefix("/./") {
      inp = format!("/{rest}");
    } else if inp == "/." {
      inp = "/".to_string();
    } else if let Some(rest) = inp.strip_prefix("/../") {
      inp = format!("/{rest}");
      if let Some(pos) = out.rfind('/') {
        out.truncate(pos);
      } else {
        out.clear();
      }
    } else if inp == "/.." {
      inp = "/".to_string();
      if let Some(pos) = out.rfind('/') {
        out.truncate(pos);
      } else {
        out.clear();
      }
    } else if inp == "." || inp == ".." {
      inp.clear();
    } else {
      let split_at = if let Some(rest) = inp.strip_prefix('/') {
        match rest.find('/') {
          Some(i) => i + 1,
          None => inp.len(),
        }
      } else {
        inp.find('/').unwrap_or(inp.len())
      };
      out.push_str(&inp[..split_at]);
      inp = inp[split_at..].to_string();
    }
  }
  out
}

/// Independent literal RFC 3986 §5.2.2 + §5.2.3 resolution oracle.
fn oracle_resolve(base: Iri<'_>, r: IriRef<'_>) -> Result<String, ResolveError> {
  let (t_scheme, t_auth, t_path, t_query, t_frag) = if let Some(rs) = r.scheme() {
    (
      rs,
      r.authority().map(|a| a.as_str()),
      oracle_remove_dot_segments(r.path()),
      r.query(),
      r.fragment(),
    )
  } else if let Some(ra) = r.authority() {
    (
      base.scheme(),
      Some(ra.as_str()),
      oracle_remove_dot_segments(r.path()),
      r.query(),
      r.fragment(),
    )
  } else if r.path().is_empty() {
    (
      base.scheme(),
      base.authority().map(|a| a.as_str()),
      base.path().to_string(),
      r.query().or_else(|| base.query()),
      r.fragment(),
    )
  } else {
    let raw_path = if r.path().starts_with('/') {
      r.path().to_string()
    } else if base.authority().is_some() && base.path().is_empty() {
      format!("/{}", r.path())
    } else if let Some(last_slash) = base.path().rfind('/') {
      format!("{}{}", &base.path()[..=last_slash], r.path())
    } else {
      r.path().to_string()
    };
    (
      base.scheme(),
      base.authority().map(|a| a.as_str()),
      oracle_remove_dot_segments(&raw_path),
      r.query(),
      r.fragment(),
    )
  };

  if t_auth.is_none() && t_path.starts_with("//") {
    return Err(ResolveError::AuthoritylessDoubleSlash);
  }

  let mut s = format!("{t_scheme}:");
  if let Some(a) = t_auth {
    s.push_str("//");
    s.push_str(a);
  }
  s.push_str(&t_path);
  if let Some(q) = t_query {
    s.push('?');
    s.push_str(q);
  }
  if let Some(f) = t_frag {
    s.push('#');
    s.push_str(f);
  }
  Ok(s)
}

/// Exhaustive cross-product RFC 3987 §6.5 / RFC 3986 §5.2 resolution grid
/// verified against an independent literal RFC 3986 §5.2 oracle and full re-parse.
#[test]
#[ignore = "exhaustive IRI resolution grid; run via CI iri-corpus"]
fn exhaustive_iri_resolution_grid() {
  let bases = [
    "http://résumé.example.org/b/c/d;p?q=\u{E000}#f",
    "http://東京.jp/α/β/γ",
    "http://東京.jp/α/β/",
    "http://東京.jp/",
    "http://東京.jp",
    "http://ü:p@[::1]:8080/é/ü?q",
    "http://192.0.2.1/a/b",
    "file:///パス/ファイル",
    "urn:é/ü/ö?q",
    "s:é/ü",
    "s:/é/ü",
    "s:/",
    "s:é",
    "s:",
  ];

  let refs = [
    "",
    "#フラグ",
    "?クエリ=\u{E000}",
    "?クエリ#フラグ",
    "g",
    "./g",
    "g/é",
    "/g/é",
    "//東京.jp/パス/../ア",
    "//ü:p@bücher.de:8080/.//x",
    "g?y=\u{E000}",
    "g#s",
    "g?y#s",
    ";x",
    "g;x",
    "g;x?y#s",
    ".",
    "./",
    "..",
    "../",
    "../g",
    "../..",
    "../../",
    "../../g",
    "../../../g",
    "../../../../g",
    "/./g",
    "/../g",
    "g.",
    ".g",
    "g..",
    "..g",
    "./../g",
    "./g/.",
    "g/./h",
    "g/../h",
    "g;x=1/./y",
    "g;x=1/../y",
    "g?y/./x",
    "g?y/../x",
    "g#s/./x",
    "g#s/../x",
    "%2e%2e/ö",
    "%2e/é",
    "/.//é",
    "..//ö",
    "/.//",
    "../..//é",
    "x:/.//é",
    "x://ü/.//é",
    "x:α/β/../γ?q=\u{E000}#f",
    "http:g",
  ];

  let mut checked = 0usize;
  let mut err_count = 0usize;
  for base_s in bases {
    let base = Iri::parse(base_s).expect("grid base must parse");
    for ref_s in refs {
      let r = IriRef::parse(ref_s).expect("grid ref must parse");
      checked += 1;
      let want = oracle_resolve(base, r);
      let max_len = base.resolved_max_len(r);

      match want {
        Err(ResolveError::AuthoritylessDoubleSlash) => {
          err_count += 1;
          let mut empty = [];
          assert_eq!(
            base.resolve_into(r, &mut empty).unwrap_err(),
            ResolveError::AuthoritylessDoubleSlash,
            "{base_s} + {ref_s} (empty buf)"
          );
          let mut buf = vec![0u8; max_len];
          assert_eq!(
            base.resolve_into(r, &mut buf).unwrap_err(),
            ResolveError::AuthoritylessDoubleSlash,
            "{base_s} + {ref_s}"
          );
          #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
          assert_eq!(
            base.resolve_to_string(r),
            Err(ResolveError::AuthoritylessDoubleSlash)
          );
        }
        Err(other) => panic!("unexpected oracle error {other:?}"),
        Ok(expected) => {
          assert!(
            max_len >= expected.len(),
            "resolved_max_len {max_len} < {} for {base_s} + {ref_s}",
            expected.len()
          );
          let mut buf = vec![0u8; max_len];
          let resolved = base
            .resolve_into(r, &mut buf)
            .unwrap_or_else(|e| panic!("{base_s} + {ref_s} failed: {e}"));
          assert_eq!(resolved.as_str(), expected, "{base_s} + {ref_s}");

          let reparsed = Iri::parse(resolved.as_str()).expect("resolved IRI must parse");
          assert_eq!(resolved.scheme(), reparsed.scheme());
          assert_eq!(resolved.authority(), reparsed.authority());
          assert_eq!(
            resolved.authority().map(|a| a.userinfo()),
            reparsed.authority().map(|a| a.userinfo())
          );
          assert_eq!(
            resolved.authority().map(|a| a.host()),
            reparsed.authority().map(|a| a.host())
          );
          assert_eq!(
            resolved.authority().map(|a| a.port_str()),
            reparsed.authority().map(|a| a.port_str())
          );
          assert_eq!(resolved.path(), reparsed.path());
          assert_eq!(resolved.query(), reparsed.query());
          assert_eq!(resolved.fragment(), reparsed.fragment());
          assert_eq!(resolved.is_ascii(), reparsed.is_ascii());

          #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
          assert_eq!(base.resolve_to_string(r), Ok(expected));
        }
      }
    }
  }
  assert_eq!(checked, bases.len() * refs.len());
  assert!(err_count > 0, "grid must exercise AuthoritylessDoubleSlash");
}

/// Exhaustive cross-product RFC 3987 §5.3 normalisation and `eq_normalized` grid
/// verifying idempotence, zero-reparse parity, agreement with `normalize_into`,
/// and full equivalence relation properties (reflexivity, symmetry, transitivity)
/// across both `Syntax` and `Scheme` modes including `AuthoritylessDoubleSlash` IRIs.
#[test]
#[ignore = "exhaustive IRI normalize and eq_normalized grid; run via CI iri-corpus"]
fn exhaustive_iri_normalize_and_eq_grid() {
  let corpus = [
    // Syntax & case equivalence classes (ASCII vs non-ASCII hosts)
    "HTTP://www.EXAMPLE.com/",
    "http://www.example.com/",
    "http://www.example.com:80/",
    "http://www.example.com:0080",
    "http://www.example.com:",
    "http://www.example.com",
    "http://www.example.com/.",
    "http://www.example.com/a/..",
    "http://www.example.com/%2e",
    "http://www.example.com/a/%2e%2e",
    "http://www.example.com:08080/",
    "http://www.example.com:8080/",
    "http://résumé.EXAMPLE.org/",
    "http://r%c3%a9sum%C3%A9.EXAMPLE.org/",
    "http://résumé.example.org/",
    "HTTP://r%C3%A9sum%c3%a9.example.org:0080",
    "http://résumé.example.org:/",
    "http://résumé.example.org:80/a/../",
    "http://résumé.example.org/a/./b/../b/%63/%7bfoo%7d/ros%C3%A9",
    "http://résumé.example.org/a/b/c/%7Bfoo%7D/rosé",
    // Percent-encoded IPv4 host reclassification
    "http://%31%32%37%2e%30%2e%30%2e%31/",
    "http://127.0.0.1/",
    "http://127.0.0.1:0080",
    // IPv6 & IPvFuture lowercasing + https/ws/wss default ports
    "HTTPS://[2001:DB8::ABCD]:0443",
    "https://[2001:db8::abcd]/",
    "WS://東京.jp:80",
    "ws://東京.jp/",
    "WSS://東京.jp:00443",
    "wss://東京.jp/",
    "foo://東京.jp:",
    "foo://東京.jp/",
    "foo://東京.jp",
    // iprivate and bidi non-decoding in §5.3
    "http://example.org/?\u{E000}",
    "http://example.org/?%EE%80%80",
    "http://example.org/?%ee%80%80",
    "http://example.org/\u{202E}",
    "http://example.org/%e2%80%ae",
    "http://example.org/%E2%80%AE",
    // %2f must never act as segment separator
    "http://example.org/a%2fb/../c",
    "http://example.org/c",
    "http://example.org/a/b/%2e%2e/c",
    "http://example.org/a/c",
    // Authorityless paths including AuthoritylessDoubleSlash equivalence classes
    "s:/.//é",
    "s:/%2e//é",
    "s:/b/..//%c3%a9",
    "s:/b/%2e%2e//%C3%A9",
    "s://é",
    "s://%c3%a9",
    "s:a/..",
    "s:/",
    "s:.",
    "s:",
    "s:é/ü/../ö",
    "s:%C3%A9/ö",
    // Userinfo + query + fragment
    "http://ü:p@EXAMPLE.com/a?q=é#f",
    "http://%c3%bc:p@example.com/a?q=%C3%A9#f",
  ];

  let iris: Vec<Iri<'_>> = corpus
    .iter()
    .map(|s| Iri::parse(s).unwrap_or_else(|e| panic!("grid IRI failed {s:?}: {e}")))
    .collect();

  for mode in [NormalizeMode::Syntax, NormalizeMode::Scheme] {
    let mut normalized: Vec<Result<String, NormalizeError>> = Vec::with_capacity(iris.len());
    let mut double_slash_count = 0usize;

    for &iri in &iris {
      let max_len = iri.normalized_max_len(mode);
      let mut buf = vec![0u8; max_len];
      match iri.normalize_into(mode, &mut buf) {
        Ok(norm) => {
          // Zero-reparse parity
          let reparsed = Iri::parse(norm.as_str()).expect("normalized IRI must parse");
          assert_eq!(norm.scheme(), reparsed.scheme());
          assert_eq!(norm.authority(), reparsed.authority());
          assert_eq!(
            norm.authority().map(|a| a.host()),
            reparsed.authority().map(|a| a.host())
          );
          assert_eq!(norm.path(), reparsed.path());
          assert_eq!(norm.query(), reparsed.query());
          assert_eq!(norm.fragment(), reparsed.fragment());
          assert_eq!(norm.is_ascii(), reparsed.is_ascii());

          // Idempotence: normalize(normalize(x)) == normalize(x)
          let mut buf2 = vec![0u8; norm.normalized_max_len(mode)];
          let norm2 = norm
            .normalize_into(mode, &mut buf2)
            .expect("second normalize must succeed");
          assert_eq!(
            norm2.as_str(),
            norm.as_str(),
            "not idempotent: {}",
            iri.as_str()
          );

          #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
          assert_eq!(iri.normalize_to_string(mode).as_deref(), Ok(norm.as_str()));

          normalized.push(Ok(norm.as_str().to_string()));
        }
        Err(NormalizeError::AuthoritylessDoubleSlash) => {
          double_slash_count += 1;
          let mut empty = [];
          assert_eq!(
            iri.normalize_into(mode, &mut empty).unwrap_err(),
            NormalizeError::AuthoritylessDoubleSlash
          );
          #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
          assert_eq!(
            iri.normalize_to_string(mode),
            Err(NormalizeError::AuthoritylessDoubleSlash)
          );
          normalized.push(Err(NormalizeError::AuthoritylessDoubleSlash));
        }
        Err(other) => panic!("unexpected normalize error {other:?} for {}", iri.as_str()),
      }
    }
    assert!(double_slash_count >= 4);

    // Pairwise parity with normalize_into + reflexivity + symmetry.
    let n = iris.len();
    let mut eq_matrix = vec![vec![false; n]; n];
    for i in 0..n {
      assert!(
        iris[i].eq_normalized(&iris[i], mode),
        "not reflexive: {}",
        iris[i].as_str()
      );
      for j in 0..n {
        let eq_ij = iris[i].eq_normalized(&iris[j], mode);
        eq_matrix[i][j] = eq_ij;
        if let (Ok(na), Ok(nb)) = (&normalized[i], &normalized[j]) {
          assert_eq!(
            eq_ij,
            na == nb,
            "eq_normalized disagreed with normalize_into ({mode:?}) on {} vs {} ({na} vs {nb})",
            iris[i].as_str(),
            iris[j].as_str()
          );
        }
      }
    }

    // Symmetry and transitivity across ALL pairs including AuthoritylessDoubleSlash!
    for i in 0..n {
      for j in 0..n {
        assert_eq!(
          eq_matrix[i][j],
          eq_matrix[j][i],
          "not symmetric ({mode:?}): {} vs {}",
          iris[i].as_str(),
          iris[j].as_str()
        );
        if eq_matrix[i][j] {
          for k in 0..n {
            if eq_matrix[j][k] {
              assert!(
                eq_matrix[i][k],
                "not transitive ({mode:?}): {} == {} == {} failed",
                iris[i].as_str(),
                iris[j].as_str(),
                iris[k].as_str()
              );
            }
          }
        }
      }
    }
  }
}
