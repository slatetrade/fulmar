use super::*;
use crate::debug_probe::{Rendered, assert_withholds_all};

#[test]
fn table_d_pct_encode_vectors() {
  let cases: [(IriEncodeSet, &str, &str); 6] = [
    (IUNRESERVED, "café 100%/a?b#c", "café%20100%25%2Fa%3Fb%23c"),
    (IREG_NAME, "bücher.de:80/a", "bücher.de%3A80%2Fa"),
    (
      IPATH,
      "/パス/a b/\u{E000}/\u{202E}/\u{009F}",
      "/パス/a%20b/%EE%80%80/%E2%80%AE/%C2%9F",
    ),
    (
      IQUERY,
      "q=東京&p=\u{E000}&b=\u{202E}&s=a b#c",
      "q=東京&p=\u{E000}&b=%E2%80%AE&s=a%20b%23c",
    ),
    (
      IFRAGMENT,
      "résumé/\u{E000}/\u{202E}#frag",
      "résumé/%EE%80%80/%E2%80%AE%23frag",
    ),
    (IUSERINFO, "üser:p@ss", "üser:p%40ss"),
  ];

  for (set, input, want) in cases {
    assert_eq!(encoded_len(input, set), Some(want.len()), "{input}");
    assert_eq!(
      Rendered::new(format_args!("{}", encode(input, set))).as_str(),
      want,
      "{input}"
    );

    let mut short = [0x99u8; 128];
    let err = encode_into(input, set, &mut short[..want.len() - 1]).unwrap_err();
    assert_eq!(err.need, want.len());
    assert_eq!(err.have, want.len() - 1);
    assert!(short[..want.len() - 1].iter().all(|&b| b == 0x99));

    let mut buf = [0u8; 128];
    let n = encode_into(input, set, &mut buf).unwrap();
    assert_eq!(n, want.len());
    assert_eq!(&buf[..n], want.as_bytes(), "{input}");
  }
}

#[test]
fn encode_set_predicates_remove_ascii_and_bidi_exclusion() {
  let stricter = IQUERY
    .remove_ascii(b'&')
    .remove_ascii(b'=')
    .remove_ascii(0xFF);
  assert!(!stricter.contains_char('&'));
  assert!(!stricter.contains_char('='));
  assert!(stricter.contains_char('?'));
  assert!(stricter.contains_char('\u{E000}'));
  assert!(stricter.contains_char('é'));

  // All 12 UAX #9 Bidi_Control scalars are excluded from every set.
  let bidi_chars = [
    '\u{061C}', '\u{200E}', '\u{200F}', '\u{202A}', '\u{202B}', '\u{202C}', '\u{202D}', '\u{202E}',
    '\u{2066}', '\u{2067}', '\u{2068}', '\u{2069}',
  ];
  for set in [
    IUNRESERVED,
    IUSERINFO,
    IREG_NAME,
    IPCHAR,
    IPATH,
    IQUERY,
    IFRAGMENT,
  ] {
    for ch in bidi_chars {
      assert!(!set.contains_char(ch), "bidi U+{:04X} leaked", ch as u32);
    }
    assert!(!set.contains_char('%'));
    assert!(!set.contains_char(' '));
    assert!(set.contains_char('a'));
    assert!(set.contains_char('é'));
  }

  assert!(IQUERY.contains_char('\u{E000}'));
  assert!(IQUERY.contains_char('\u{10FFFD}'));
  assert!(!IPATH.contains_char('\u{E000}'));
  assert!(!IFRAGMENT.contains_char('\u{E000}'));
  assert!(IPCHAR.contains_char('@'));
  assert!(!IPCHAR.contains_char('/'));
}

#[test]
fn debug_redaction_withholds_all_nine_spec_markers() {
  let full =
    "https://s3cr3t-üs3r:p4ss-ö@priv-höst.internal:8443/s3ns1t1ve/päth?t0k3n=αβγ\u{E000}#fr4g-秘密";
  let markers = [
    "s3cr3t",
    "üs3r",
    "p4ss",
    "priv-höst",
    "8443",
    "s3ns1t1ve",
    "t0k3n",
    "αβγ",
    "秘密",
  ];
  let enc = encode(full, IUNRESERVED);
  assert_withholds_all(&enc, full.as_bytes(), &markers);
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn heap_encode_to_cow_borrows_when_unchanged() {
  use std::borrow::Cow;

  assert!(matches!(
    encode_to_cow("café-123_~.", IUNRESERVED),
    Cow::Borrowed("café-123_~.")
  ));
  assert!(matches!(
    encode_to_cow("café 100%", IUNRESERVED),
    Cow::Owned(ref s) if s == "café%20100%25"
  ));
  assert!(matches!(
    encode_to_cow("p=\u{E000}", IQUERY),
    Cow::Borrowed("p=\u{E000}")
  ));
  assert!(matches!(
    encode_to_cow("b=\u{202E}", IQUERY),
    Cow::Owned(ref s) if s == "b=%E2%80%AE"
  ));
}

#[cfg(feature = "cower")]
mod cower_tests {
  use super::*;

  struct InlinePolicy<const N: usize>;

  struct InlineString<const N: usize> {
    buf: [u8; N],
    len: usize,
  }

  impl<const N: usize> Default for InlineString<N> {
    fn default() -> Self {
      Self {
        buf: [0u8; N],
        len: 0,
      }
    }
  }

  impl<const N: usize> core::borrow::Borrow<str> for InlineString<N> {
    fn borrow(&self) -> &str {
      self
        .buf
        .get(..self.len)
        .and_then(|bytes| core::str::from_utf8(bytes).ok())
        .unwrap_or("")
    }
  }

  impl<const N: usize> core::fmt::Write for InlineString<N> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
      let bytes = s.as_bytes();
      let tail = self.buf.get_mut(self.len..).ok_or(core::fmt::Error)?;
      let (dst, _) = tail
        .split_at_mut_checked(bytes.len())
        .ok_or(core::fmt::Error)?;
      dst.copy_from_slice(bytes);
      self.len = self.len.saturating_add(bytes.len());
      Ok(())
    }
  }

  impl<const N: usize> cower::ToOwned<InlinePolicy<N>> for str {
    type Owned = InlineString<N>;
    type Storage<'a> = cower::CowRepr<'a, Self, InlinePolicy<N>>;
  }

  #[test]
  fn try_encode_to_cower_borrows_past_capacity_and_writes_inline() {
    let clean = "café-東京-unreserved_123";
    let borrowed = try_encode_to_cower::<InlinePolicy<4>>(clean, IUNRESERVED)
      .expect("borrowed path ignores capacity");
    assert!(borrowed.is_borrowed());
    assert_eq!(borrowed.as_ref(), clean);
    assert_eq!(borrowed.as_ref().as_ptr(), clean.as_ptr());

    let empty = try_encode_to_cower::<InlinePolicy<0>>("", IUNRESERVED).expect("empty borrows");
    assert!(empty.is_borrowed());
    assert_eq!(empty.as_ref(), "");

    let ipriv_query = try_encode_to_cower::<InlinePolicy<2>>("p=\u{E000}", IQUERY)
      .expect("iprivate allowed in IQUERY");
    assert!(ipriv_query.is_borrowed());

    let ipriv_path =
      try_encode_to_cower::<InlinePolicy<11>>("p=\u{E000}", IPATH).expect("exact 11 bytes fit");
    assert!(ipriv_path.is_owned());
    assert_eq!(ipriv_path.as_ref(), "p=%EE%80%80");

    let bidi = try_encode_to_cower::<InlinePolicy<11>>("b=\u{202E}", IQUERY)
      .expect("bidi encoded to exact 11 bytes");
    assert!(bidi.is_owned());
    assert_eq!(bidi.as_ref(), "b=%E2%80%AE");

    assert_eq!(
      try_encode_to_cower::<InlinePolicy<10>>("b=\u{202E}", IQUERY).err(),
      Some(core::fmt::Error)
    );
    assert_eq!(
      try_encode_to_cower::<InlinePolicy<4>>("a b", IUNRESERVED).err(),
      Some(core::fmt::Error)
    );
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[test]
  fn heap_encode_to_cower_supports_default_and_immutable_policies() {
    struct ImmutableStrPolicy;

    struct ImmutableStr(std::boxed::Box<str>);

    impl From<std::string::String> for ImmutableStr {
      fn from(s: std::string::String) -> Self {
        Self(s.into_boxed_str())
      }
    }

    impl core::borrow::Borrow<str> for ImmutableStr {
      fn borrow(&self) -> &str {
        &self.0
      }
    }

    impl cower::ToOwned<ImmutableStrPolicy> for str {
      type Owned = ImmutableStr;
      type Storage<'a> = cower::CowRepr<'a, Self, ImmutableStrPolicy>;
    }

    let plain = "café-123";
    let b: cower::Cow<'_, str> = encode_to_cower(plain, IUNRESERVED);
    assert!(b.is_borrowed());
    assert_eq!(b.as_ref().as_ptr(), plain.as_ptr());

    let o: cower::Cow<'_, str> = encode_to_cower("café 100%", IUNRESERVED);
    assert!(o.is_owned());
    assert_eq!(o.as_ref(), "café%20100%25");

    let imm_b = encode_to_cower::<ImmutableStrPolicy>(plain, IUNRESERVED);
    assert!(imm_b.is_borrowed());
    assert_eq!(imm_b.as_ref().as_ptr(), plain.as_ptr());

    let imm_o = encode_to_cower::<ImmutableStrPolicy>("café 100%", IUNRESERVED);
    assert!(imm_o.is_owned());
    assert_eq!(imm_o.as_ref(), "café%20100%25");
  }
}
