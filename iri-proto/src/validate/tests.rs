use super::*;

#[test]
fn validate_top_level_productions() {
  assert!(iri("http://résumé.example.org/Dürst?q=\u{E000}#é").is_ok());
  assert_eq!(
    iri("/relative"),
    Err(IriError::new(IriErrorKind::MissingScheme, 0))
  );

  assert!(iri_reference("/relative/é").is_ok());
  assert!(iri_reference("http://résumé.example.org/").is_ok());
  assert_eq!(
    iri_reference("é:foo"),
    Err(IriError::new(IriErrorKind::ColonInFirstSegment, 2))
  );

  assert!(absolute_iri("http://résumé.example.org/a?q=\u{E000}").is_ok());
  assert_eq!(
    absolute_iri("http://résumé.example.org/a#frag"),
    Err(IriError::new(IriErrorKind::Fragment, 29))
  );
  assert_eq!(
    absolute_iri("http://h/?q#frag"),
    Err(IriError::new(IriErrorKind::Fragment, 11))
  );
  assert_eq!(
    absolute_iri("http://h/#bad "),
    Err(IriError::new(IriErrorKind::Fragment, 9))
  );
  assert_eq!(
    absolute_iri("/relative"),
    Err(IriError::new(IriErrorKind::MissingScheme, 0))
  );

  assert!(irelative_ref("").is_ok());
  assert!(irelative_ref("//東京.jp/パス?q=\u{E000}#f").is_ok());
  assert!(irelative_ref("/a:b/é").is_ok());
  assert!(irelative_ref("./é:foo").is_ok());
  assert!(irelative_ref("?q=\u{E000}").is_ok());
  assert!(irelative_ref("#é").is_ok());
  assert_eq!(
    irelative_ref("http://example.com/"),
    Err(IriError::new(IriErrorKind::ColonInFirstSegment, 4))
  );
  assert_eq!(
    irelative_ref("é:foo"),
    Err(IriError::new(IriErrorKind::ColonInFirstSegment, 2))
  );
}

#[test]
fn validate_component_productions_and_predicates() {
  assert!(iauthority("üser:p4ss@東京.jp:8080").is_ok());
  assert!(iauthority("[::1]:443").is_ok());
  assert_eq!(
    iauthority("é:80é"),
    Err(IriError::new(IriErrorKind::Port, 5))
  );

  assert!(iuserinfo("üser:p4ss%20!$&'()*+,;=").is_ok());
  assert_eq!(
    iuserinfo("a@b"),
    Err(IriError::new(IriErrorKind::Userinfo, 1))
  );
  assert_eq!(
    iuserinfo("\u{E000}"),
    Err(IriError::new(IriErrorKind::Userinfo, 0))
  );
  assert_eq!(
    iuserinfo("a%2"),
    Err(IriError::new(IriErrorKind::Percent, 1))
  );

  assert!(ireg_name("bücher.de%20!$&'()*+,;=").is_ok());
  assert_eq!(ireg_name("a:b"), Err(IriError::new(IriErrorKind::Host, 1)));
  assert_eq!(
    ireg_name("\u{E000}"),
    Err(IriError::new(IriErrorKind::Host, 0))
  );
  assert_eq!(
    ireg_name("%ZZ"),
    Err(IriError::new(IriErrorKind::Percent, 0))
  );

  assert!(ipath("").is_ok());
  assert!(ipath("/パス/a:b@c/%20").is_ok());
  assert!(ipath("a:b/c").is_ok());
  assert_eq!(ipath("/a?b"), Err(IriError::new(IriErrorKind::Path, 2)));
  assert_eq!(
    ipath("/\u{E000}"),
    Err(IriError::new(IriErrorKind::Path, 1))
  );
  assert_eq!(ipath("/%2"), Err(IriError::new(IriErrorKind::Percent, 1)));

  assert!(iquery("k=東京&\u{E000}/\u{10FFFD}?x=1").is_ok());
  assert_eq!(iquery("a#b"), Err(IriError::new(IriErrorKind::Query, 1)));
  assert_eq!(
    iquery("\u{FFFFE}"),
    Err(IriError::new(IriErrorKind::Query, 0))
  );
  assert_eq!(iquery("%"), Err(IriError::new(IriErrorKind::Percent, 0)));

  assert!(ifragment("フラグ/a?b:c@d").is_ok());
  assert_eq!(
    ifragment("\u{E000}"),
    Err(IriError::new(IriErrorKind::Fragment, 0))
  );
  assert_eq!(
    ifragment("a#b"),
    Err(IriError::new(IriErrorKind::Fragment, 1))
  );
  assert_eq!(
    ifragment("a%2"),
    Err(IriError::new(IriErrorKind::Percent, 1))
  );

  assert!(is_ucschar('\u{00A0}'));
  assert!(!is_ucschar('\u{009F}'));
  assert!(!is_ucschar('\u{E000}'));
  assert!(is_iprivate('\u{E000}'));
  assert!(!is_iprivate('\u{00A0}'));
  assert!(is_bidi_format_char('\u{202E}'));
  assert!(is_bidi_format_char('\u{061C}'));
  assert!(is_bidi_format_char('\u{2066}'));
  assert!(!is_bidi_format_char('A'));
}
