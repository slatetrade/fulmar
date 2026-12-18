use super::*;
use crate::debug_probe::{Rendered, assert_withholds_all};

#[test]
fn endpoint_representation_fits_cap() {
  assert_eq!(
    core::mem::size_of::<Endpoint<'static>>(),
    10 * core::mem::size_of::<usize>()
  );
  assert!(core::mem::size_of::<Endpoint<'static>>() <= 12 * core::mem::size_of::<usize>());
}

#[test]
fn scheme_properties_match_rfc_defaults() {
  assert_eq!(Scheme::Http.as_str(), "http");
  assert_eq!(Scheme::Https.as_str(), "https");
  assert_eq!(Scheme::Ws.as_str(), "ws");
  assert_eq!(Scheme::Wss.as_str(), "wss");

  assert!(!Scheme::Http.is_tls());
  assert!(Scheme::Https.is_tls());
  assert!(!Scheme::Ws.is_tls());
  assert!(Scheme::Wss.is_tls());

  assert!(!Scheme::Http.is_websocket());
  assert!(!Scheme::Https.is_websocket());
  assert!(Scheme::Ws.is_websocket());
  assert!(Scheme::Wss.is_websocket());

  assert_eq!(Scheme::Http.default_port(), 80);
  assert_eq!(Scheme::Https.default_port(), 443);
  assert_eq!(Scheme::Ws.default_port(), 80);
  assert_eq!(Scheme::Wss.default_port(), 443);
}

#[test]
fn debug_redaction_withholds_markers_on_endpoint_base_joined_and_target() {
  let helius = "https://mainnet.helius-rpc.com?api-key=SECRET_MARKER";
  let helius_ep = Endpoint::parse(helius).expect("helius endpoint");
  assert_withholds_all(
    &helius_ep,
    helius.as_bytes(),
    &["mainnet.helius-rpc.com", "SECRET_MARKER"],
  );
  let helius_rt = helius_ep.request_target();
  assert_withholds_all(&helius_rt, helius.as_bytes(), &["SECRET_MARKER"]);

  let full = "https://HOSTMARK.example:8443/PATHMARK?QUERYMARK";
  let ep = Endpoint::parse(full).expect("full endpoint");
  assert_withholds_all(&ep, full.as_bytes(), &["HOSTMARK", "PATHMARK", "QUERYMARK"]);
  let ep_dbg = Rendered::debug(&ep);
  assert!(ep_dbg.as_str().contains("scheme: Https"));
  assert!(ep_dbg.as_str().contains("port: 8443"));
  assert!(ep_dbg.as_str().contains("port_written: true"));
  assert!(ep_dbg.as_str().contains("path_len: 9"));
  assert!(ep_dbg.as_str().contains("query_len: Some(9)"));

  let no_port = Endpoint::parse("http://example.com:").expect("empty port");
  assert!(
    Rendered::debug(&no_port)
      .as_str()
      .contains("port_written: false")
  );
  let absent_port = Endpoint::parse("http://example.com").expect("absent port");
  assert!(
    Rendered::debug(&absent_port)
      .as_str()
      .contains("port_written: false")
  );

  let base_input = "https://HOSTMARK/BASEMARK";
  let rel_input = "RELMARK?token=SECRET_MARKER";
  let combined = b"https://HOSTMARK/BASEMARK/RELMARK?token=SECRET_MARKER";
  let markers = ["HOSTMARK", "BASEMARK", "RELMARK", "SECRET_MARKER"];

  let base = BaseEndpoint::parse(base_input).expect("base endpoint");
  assert_withholds_all(&base, base_input.as_bytes(), &["HOSTMARK", "BASEMARK"]);
  assert!(
    Rendered::debug(&base)
      .as_str()
      .starts_with("BaseEndpoint(Endpoint {")
  );

  let joined = base.join(rel_input).expect("join succeeds");
  assert_withholds_all(&joined, combined, &markers);
  let joined_dbg = Rendered::debug(&joined);
  assert!(joined_dbg.as_str().contains("scheme: Https"));
  assert!(joined_dbg.as_str().contains("base_len: 25"));
  assert!(joined_dbg.as_str().contains("slash: true"));
  assert!(joined_dbg.as_str().contains("tail_len: 27"));

  let target = joined.target();
  assert_withholds_all(&target, combined, &["BASEMARK", "RELMARK", "SECRET_MARKER"]);
  let target_dbg = Rendered::debug(&target);
  assert!(target_dbg.as_str().contains("len: 37"));
  assert!(target_dbg.as_str().contains("slash: true"));
}

#[test]
fn debug_redaction_and_display_on_endpoint_and_join_errors() {
  let ep_bad = [
    ("ftp://MARK/", EndpointErrorKind::UnsupportedScheme),
    ("http:/MARK", EndpointErrorKind::MissingAuthority),
    ("https://USERMARK@h/", EndpointErrorKind::Userinfo),
    ("https:///MARK", EndpointErrorKind::EmptyHost),
    ("https://HOST%41MARK/", EndpointErrorKind::EncodedHost),
    ("https://[v1.MARK]/", EndpointErrorKind::IpvFuture),
    ("https://MARK:0/", EndpointErrorKind::PortOutOfRange),
    ("https://h/p#MARK", EndpointErrorKind::Fragment),
    (
      "https://h/MARK ",
      EndpointErrorKind::Syntax(UriErrorKind::Path),
    ),
  ];
  for (input, want) in ep_bad {
    let err = Endpoint::parse(input).unwrap_err();
    assert_eq!(err.kind(), want, "{input}");
    assert_withholds_all(&err, input.as_bytes(), &["MARK"]);
    assert!(
      !Rendered::new(format_args!("{err}"))
        .as_str()
        .contains("MARK")
    );
    let _: &dyn core::error::Error = &err;
  }

  let base_q = "https://h/v1?MARK";
  let err_q = BaseEndpoint::parse(base_q).unwrap_err();
  assert_eq!(err_q.kind(), EndpointErrorKind::Query);
  assert_withholds_all(&err_q, base_q.as_bytes(), &["MARK"]);
  assert!(
    !Rendered::new(format_args!("{err_q}"))
      .as_str()
      .contains("MARK")
  );

  let base = BaseEndpoint::parse("https://api.venue.com/v1").unwrap();
  let join_bad = [
    ("//MARK", JoinErrorKind::NetworkPath),
    ("MARK/../admin", JoinErrorKind::DotSegment),
    ("MARK#frag", JoinErrorKind::Fragment),
    ("MARK x", JoinErrorKind::Syntax(UriErrorKind::Path)),
    ("MARK?x y", JoinErrorKind::Syntax(UriErrorKind::Query)),
    ("MARK%2", JoinErrorKind::Syntax(UriErrorKind::Percent)),
  ];
  for (rel, want) in join_bad {
    let err = base.join(rel).unwrap_err();
    assert_eq!(err.kind(), want, "{rel}");
    assert_withholds_all(&err, rel.as_bytes(), &["MARK"]);
    assert!(
      !Rendered::new(format_args!("{err}"))
        .as_str()
        .contains("MARK")
    );
    let _: &dyn core::error::Error = &err;
  }
}

#[test]
fn write_into_checked_at_every_short_length_and_exact_length() {
  let ep_bare = Endpoint::parse("https://h?q=1").unwrap();
  let rt_bare = ep_bare.request_target();
  assert_write_into_exhaustive(&rt_bare, b"/?q=1");

  let ep_empty = Endpoint::parse("http://example.com").unwrap();
  assert_write_into_exhaustive(&ep_empty.request_target(), b"/");

  let base = BaseEndpoint::parse("https://api.venue.com/v1").unwrap();
  let joined = base.join("orders?a=1").unwrap();
  assert_write_into_exhaustive_joined(&joined, b"https://api.venue.com/v1/orders?a=1");
  assert_write_into_exhaustive(&joined.target(), b"/v1/orders?a=1");

  let ws_base = BaseEndpoint::parse("wss://h/v1").unwrap();
  let ws_joined = ws_base.join("chat?").unwrap();
  assert_write_into_exhaustive_joined(&ws_joined, b"wss://h/v1/chat?");
  assert_write_into_exhaustive(&ws_joined.target(), b"/v1/chat");
}

fn assert_write_into_exhaustive(rt: &RequestTarget<'_>, want: &[u8]) {
  assert_eq!(rt.rendered_len(), want.len());
  let mut buf = [0xAAu8; 64];
  for cap in 0..want.len() {
    assert_eq!(
      rt.write_into(&mut buf[..cap]),
      Err(BufferTooSmall {
        need: want.len(),
        have: cap,
      })
    );
    assert!(buf.iter().all(|&b| b == 0xAA));
  }
  assert_eq!(rt.write_into(&mut buf[..want.len()]), Ok(want.len()));
  assert_eq!(&buf[..want.len()], want);
  assert!(buf[want.len()..].iter().all(|&b| b == 0xAA));
  assert_eq!(
    Rendered::new(format_args!("{rt}")).as_str().as_bytes(),
    want
  );
}

fn assert_write_into_exhaustive_joined(joined: &Joined<'_>, want: &[u8]) {
  assert_eq!(joined.rendered_len(), want.len());
  let mut buf = [0x55u8; 64];
  for cap in 0..want.len() {
    assert_eq!(
      joined.write_into(&mut buf[..cap]),
      Err(BufferTooSmall {
        need: want.len(),
        have: cap,
      })
    );
    assert!(buf.iter().all(|&b| b == 0x55));
  }
  assert_eq!(joined.write_into(&mut buf[..want.len()]), Ok(want.len()));
  assert_eq!(&buf[..want.len()], want);
  assert!(buf[want.len()..].iter().all(|&b| b == 0x55));
  assert_eq!(
    Rendered::new(format_args!("{joined}")).as_str().as_bytes(),
    want
  );
}

#[test]
fn error_precedence_and_join_edge_cases() {
  // BaseEndpoint::parse reports Query before Fragment.
  let qf = BaseEndpoint::parse("https://h/p?q#f").unwrap_err();
  assert_eq!((qf.kind(), qf.at()), (EndpointErrorKind::Query, 11));

  // BaseEndpoint::from_endpoint reports Query at '?'.
  let ep = Endpoint::parse("https://h/v1?k=1").unwrap();
  let ep_q = BaseEndpoint::from_endpoint(ep).unwrap_err();
  assert_eq!((ep_q.kind(), ep_q.at()), (EndpointErrorKind::Query, 12));

  // Userinfo takes precedence over EmptyHost, IpvFuture/EncodedHost over PortOutOfRange.
  let ui = Endpoint::parse("https://user:@h/").unwrap_err();
  assert_eq!((ui.kind(), ui.at()), (EndpointErrorKind::Userinfo, 8));
  let fut_port = Endpoint::parse("http://[v1.x]:0/").unwrap_err();
  assert_eq!(
    (fut_port.kind(), fut_port.at()),
    (EndpointErrorKind::IpvFuture, 7)
  );
  let enc_port = Endpoint::parse("http://ex%41.com:0/").unwrap_err();
  assert_eq!(
    (enc_port.kind(), enc_port.at()),
    (EndpointErrorKind::EncodedHost, 9)
  );

  // Join edge cases: dot-segment closing at '?' or '#', semicolon parameters, empty segments.
  let base = BaseEndpoint::parse("https://api.venue.com/v1").unwrap();
  assert_eq!(
    base.join("..#x").unwrap_err(),
    JoinError::new(JoinErrorKind::DotSegment, 0)
  );
  assert_eq!(
    base.join(".?x").unwrap_err(),
    JoinError::new(JoinErrorKind::DotSegment, 0)
  );
  assert_eq!(
    base.join("..;a/b").unwrap_err(),
    JoinError::new(JoinErrorKind::DotSegment, 0)
  );
  assert_eq!(
    base.join("a%5c.%5Cb").unwrap_err(),
    JoinError::new(JoinErrorKind::DotSegment, 0)
  );
  let semi = base.join(";../b").unwrap();
  assert_eq!(
    Rendered::new(format_args!("{semi}")).as_str(),
    "https://api.venue.com/v1/;../b"
  );
  let double_encoded = base.join("%252e%252e/b").unwrap();
  assert_eq!(
    Rendered::new(format_args!("{double_encoded}")).as_str(),
    "https://api.venue.com/v1/%252e%252e/b"
  );
  let disp = Rendered::new(format_args!("{base}"));
  assert_eq!(disp.as_str(), "https://api.venue.com/v1");
  let ep_disp = Rendered::new(format_args!("{}", base.endpoint()));
  assert_eq!(ep_disp.as_str(), "https://api.venue.com/v1");
}

#[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
#[test]
fn request_target_to_cow_borrows_when_as_str_is_some() {
  use std::borrow::Cow;

  let uri = "https://example.com/v1/orders?x=1";
  let ep = Endpoint::parse(uri).unwrap();
  let rt = ep.request_target();
  let cow = rt.to_cow();
  assert!(matches!(cow, Cow::Borrowed("/v1/orders?x=1")));
  assert_eq!(cow.as_ptr(), uri.as_bytes()[19..].as_ptr());

  let bare = Endpoint::parse("https://example.com?x=1").unwrap();
  let bare_cow = bare.request_target().to_cow();
  assert!(matches!(bare_cow, Cow::Owned(ref s) if s == "/?x=1"));

  let empty = Endpoint::parse("https://example.com").unwrap();
  let empty_cow = empty.request_target().to_cow();
  assert!(matches!(empty_cow, Cow::Borrowed("/")));

  let base = BaseEndpoint::parse("https://api.venue.com/v1").unwrap();
  let joined = base.join("orders").unwrap();
  let joined_cow = joined.target().to_cow();
  assert!(matches!(joined_cow, Cow::Owned(ref s) if s == "/v1/orders"));
}

#[test]
fn joined_as_str_reflects_zero_copy_fast_path() {
  let base_path = BaseEndpoint::parse("https://api.venue.com/v1").unwrap();
  let same_v1 = base_path.join("").unwrap();
  assert_eq!(same_v1.as_str(), Some("https://api.venue.com/v1"));
  assert_eq!(
    same_v1.as_str().unwrap().as_ptr(),
    base_path.as_str().as_ptr()
  );

  let with_seg = base_path.join("orders").unwrap();
  assert_eq!(with_seg.as_str(), None);
  let with_slash_seg = base_path.join("/orders").unwrap();
  assert_eq!(with_slash_seg.as_str(), None);

  let base_slash = BaseEndpoint::parse("https://api.venue.com/").unwrap();
  assert_eq!(
    base_slash.join("").unwrap().as_str(),
    Some("https://api.venue.com/")
  );
  assert_eq!(
    base_slash.join("/").unwrap().as_str(),
    Some("https://api.venue.com/")
  );

  let base_empty = BaseEndpoint::parse("https://api.venue.com").unwrap();
  assert_eq!(base_empty.join("").unwrap().as_str(), None);
  assert_eq!(base_empty.join("/").unwrap().as_str(), None);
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
  fn request_target_and_joined_try_to_cower_bare_no_std() {
    let uri = "https://h/a?b";
    let ep_b = Endpoint::parse(uri).unwrap();
    let rt_b = ep_b
      .request_target()
      .try_to_cower::<InlinePolicy<2>>()
      .unwrap();
    assert!(rt_b.is_borrowed());
    assert_eq!(rt_b.as_ref(), "/a?b");
    assert_eq!(rt_b.as_ref().as_ptr(), uri.as_bytes()[9..].as_ptr());

    let ep_root = Endpoint::parse("https://h").unwrap();
    let rt_root = ep_root
      .request_target()
      .try_to_cower::<InlinePolicy<0>>()
      .unwrap();
    assert!(rt_root.is_borrowed());
    assert_eq!(rt_root.as_ref(), "/");

    let ep_q = Endpoint::parse("https://h?q").unwrap();
    let rt_q = ep_q
      .request_target()
      .try_to_cower::<InlinePolicy<3>>()
      .unwrap();
    assert!(rt_q.is_owned());
    assert_eq!(rt_q.as_ref(), "/?q");
    assert_eq!(
      ep_q
        .request_target()
        .try_to_cower::<InlinePolicy<2>>()
        .err(),
      Some(core::fmt::Error)
    );

    let base = BaseEndpoint::parse("https://api.venue.com/v1").unwrap();
    let joined_same = base.join("").unwrap();
    let j_b = joined_same.try_to_cower::<InlinePolicy<4>>().unwrap();
    assert!(j_b.is_borrowed());
    assert_eq!(j_b.as_ref(), "https://api.venue.com/v1");
    assert_eq!(j_b.as_ref().as_ptr(), base.as_str().as_ptr());

    let joined_ord = base.join("orders").unwrap();
    let j_o = joined_ord.try_to_cower::<InlinePolicy<32>>().unwrap();
    assert!(j_o.is_owned());
    assert_eq!(j_o.as_ref(), "https://api.venue.com/v1/orders");

    let rt_join = joined_ord
      .target()
      .try_to_cower::<InlinePolicy<16>>()
      .unwrap();
    assert!(rt_join.is_owned());
    assert_eq!(rt_join.as_ref(), "/v1/orders");

    assert_eq!(
      joined_ord.try_to_cower::<InlinePolicy<30>>().err(),
      Some(core::fmt::Error)
    );
  }

  #[cfg(any(feature = "alloc", feature = "std", feature = "no-atomic"))]
  #[test]
  fn request_target_and_joined_to_cower_heap_policies() {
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

    let ep_b = Endpoint::parse("https://h/a?b").unwrap();
    let rt_def_b: cower::Cow<'_, str> = ep_b.request_target().to_cower();
    assert!(rt_def_b.is_borrowed());
    assert_eq!(rt_def_b.as_ref(), "/a?b");

    let ep_q = Endpoint::parse("https://h?q").unwrap();
    let rt_def_o: cower::Cow<'_, str> = ep_q.request_target().to_cower();
    assert!(rt_def_o.is_owned());
    assert_eq!(rt_def_o.as_ref(), "/?q");

    let rt_imm_b = ep_b.request_target().to_cower::<ImmutableStrPolicy>();
    assert!(rt_imm_b.is_borrowed());
    assert_eq!(rt_imm_b.as_ref(), "/a?b");
    let rt_imm_o = ep_q.request_target().to_cower::<ImmutableStrPolicy>();
    assert!(rt_imm_o.is_owned());
    assert_eq!(rt_imm_o.as_ref(), "/?q");

    let base = BaseEndpoint::parse("https://api.venue.com/v1").unwrap();
    let j_b: cower::Cow<'_, str> = base.join("").unwrap().to_cower();
    assert!(j_b.is_borrowed());
    assert_eq!(j_b.as_ref(), "https://api.venue.com/v1");
    assert_eq!(j_b.as_ref().as_ptr(), base.as_str().as_ptr());

    let j_o: cower::Cow<'_, str> = base.join("orders").unwrap().to_cower();
    assert!(j_o.is_owned());
    assert_eq!(j_o.as_ref(), "https://api.venue.com/v1/orders");

    let j_imm_b = base.join("").unwrap().to_cower::<ImmutableStrPolicy>();
    assert!(j_imm_b.is_borrowed());
    let j_imm_o = base
      .join("orders")
      .unwrap()
      .to_cower::<ImmutableStrPolicy>();
    assert!(j_imm_o.is_owned());
    assert_eq!(j_imm_o.as_ref(), "https://api.venue.com/v1/orders");
  }
}
