//! RFC 9112 §3.3: the target URI of a request, reconstructed from its
//! request-target, its `Host` field value and the scheme of the connection it
//! arrived on.
//!
//! The request-target's own parts are [`Target`]'s accessors, beside the parser
//! whose split they share. What is here is the one rule that needs more than
//! the request-line to answer.

use super::request_line::Target;

/// A request's target URI, as RFC 9112 §3.3 reconstructs it: a scheme, an
/// authority and a combined path and query, each borrowed.
///
/// Built by [`target_uri`], which says where each part comes from. The parts
/// are as sent and are not normalized, so two target URIs that RFC 9110 §4.2.3
/// calls equivalent can differ here part for part; a caller comparing them
/// normalizes first, as [`Target`]'s note on equality says. That is also why
/// there is no `PartialEq` to compare them with.
///
/// [`Display`](core::fmt::Display) recombines the parts and allocates nothing.
///
/// `Debug` prints the three parts' lengths and none of the parts: the authority
/// is the request's host, and the path and query can carry a token.
#[derive(Copy, Clone)]
pub struct TargetUri<'a> {
  /// The absolute-form URI's own scheme, or the one the caller supplied.
  scheme: &'a str,
  /// The absolute-form URI's authority, the authority-form target, or the
  /// `Host` field value; empty where RFC 9112 §3.3 makes it so.
  authority: &'a str,
  /// The origin-form target, all that follows the absolute-form authority, or
  /// empty for authority-form and asterisk-form.
  path_and_query: &'a str,
}

impl<'a> TargetUri<'a> {
  /// The scheme: the absolute-form URI's own, in the case the sender wrote it,
  /// or the `scheme` the caller passed [`target_uri`] for every other form.
  pub const fn scheme(&self) -> &'a str {
    self.scheme
  }

  /// The authority: the absolute-form URI's, the authority-form target, or the
  /// `Host` field value, as sent. Empty where RFC 9112 §3.3 makes it so, which
  /// [`target_uri`] leaves for its caller to decide about.
  pub const fn authority(&self) -> &'a str {
    self.authority
  }

  /// The combined path and query, as sent. Empty for authority-form and
  /// asterisk-form. After an absolute-form authority it can be empty or a bare
  /// `?query`, and [`Target::path_and_query`] says how a router reads both.
  pub const fn path_and_query(&self) -> &'a str {
    self.path_and_query
  }
}

impl core::fmt::Debug for TargetUri<'_> {
  /// The scheme's, the authority's and the path and query's lengths. Never a
  /// part itself: a derived impl would print the request's host and its path
  /// and query, which can carry a token.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.debug_struct("TargetUri")
      .field("scheme_len", &self.scheme.len())
      .field("authority_len", &self.authority.len())
      .field("path_and_query_len", &self.path_and_query.len())
      .finish_non_exhaustive()
  }
}

/// RFC 9112 §3.3's fourth bullet: "The components of a reconstructed target
/// URI, once determined as above, can be recombined into absolute-URI form by
/// concatenating the scheme, `://`, authority, and combined path and query
/// component."
///
/// Written into the formatter one part at a time, so it allocates nothing. For
/// an absolute-form target it is the URI as received. With an empty authority
/// it is no valid `http` or `https` URI, `http:///p` for one, which is the case
/// [`target_uri`] leaves to its caller.
impl core::fmt::Display for TargetUri<'_> {
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    f.write_str(self.scheme)?;
    f.write_str("://")?;
    f.write_str(self.authority)?;
    f.write_str(self.path_and_query)
  }
}

/// Reconstructs a request's target URI from its request-target, its `Host`
/// field value and the scheme of the connection it arrived on (RFC 9112 §3.3).
///
/// §3.3 opens: "The target URI is the request-target when the request-target is
/// in absolute-form." An absolute-form target is therefore only split. Every
/// other form is rebuilt from §3.3's bullets, one part each:
///
/// - **Scheme.** The absolute-form URI's own, as sent, and `scheme` is not
///   used. For every other form, `scheme`, which only the caller can know: "If
///   the server's configuration provides for a fixed URI scheme, or a scheme is
///   provided by a trusted outbound gateway, that scheme is used for the target
///   URI. This is common in large-scale deployments because a gateway server
///   will receive the client's connection context and replace that with their
///   own connection to the inbound server. Otherwise, if the request is
///   received over a secured connection, the target URI's scheme is `https`; if
///   not, the scheme is `http`."
/// - **Authority.** The absolute-form URI's own, and `host` is not used: RFC
///   9112 §3.2.2 says the origin server "MUST ignore the received Host header
///   field" and uses the host information of the request-target instead. The
///   authority-form target itself. For origin-form and asterisk-form, `host`:
///   "If there is no Host header field or if its field value is empty or
///   invalid, the target URI's authority component is empty."
/// - **Path and query.** [`Target::path_and_query`]: the origin-form target, or
///   all that follows the absolute-form authority. Empty for the other two
///   forms: "If the request-target is in authority-form or asterisk-form, the
///   target URI's combined path and query component is empty."
///
/// [`TargetUri`]'s `Display` is the fourth bullet, the three recombined.
///
/// # The `Host` value
///
/// `host` is the head's `Host` field value with its OWS trimmed, which is what
/// [`HeadView::header`](crate::HeadView::header) hands out, borrowed as `str`:
/// `view.header("host").and_then(|value| core::str::from_utf8(value).ok())`.
///
/// On a request head that a server connection hands out, that conversion drops
/// nothing. Such a head has passed RFC 9112 §3.2's `Host` checks, so it carries
/// at most one `Host` line, and that line's value is a valid authority, which is
/// ASCII, or empty. The same checks are why the third of §3.3's cases, an
/// invalid `Host` value, never reaches this function from such a head. A value
/// taken from anywhere else is taken as given: this function does not validate
/// it.
///
/// # An empty authority
///
/// RFC 9110 §4.2.1 and §4.2.2 give `http` and `https` a non-empty host, and RFC
/// 9112 §3.3 leaves an empty authority to the server, which "can reject the
/// request or determine whether a configured default applies that is consistent
/// with the incoming connection's context". [`TargetUri::authority`] hands the
/// empty authority over, and this function makes neither choice.
///
/// # A target built by hand
///
/// An `Absolute` whose `uri` does not split, which the parser never produces,
/// gets the caller's `scheme` and an empty authority and path and query: each
/// of the [`Target`] accessors answers `None` for it, and each `None` is read as
/// the part's §3.3 default.
pub fn target_uri<'a>(
  target: &Target<'a>,
  host: Option<&'a str>,
  scheme: &'a str,
) -> TargetUri<'a> {
  let authority = match *target {
    // RFC 9112 §3.2.2 for the absolute-form, whose own host information stands
    // in place of the received `Host`; §3.3's second bullet for the
    // authority-form, which is the authority.
    Target::Absolute { .. } | Target::Authority { .. } => target.authority(),
    Target::Origin { .. } | Target::Asterisk => host,
  };
  TargetUri {
    scheme: target.scheme().unwrap_or(scheme),
    authority: authority.unwrap_or_default(),
    path_and_query: target.path_and_query().unwrap_or_default(),
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use crate::{
    head::{
      request_line::{ACCEPTED_ABSOLUTE_URIS, parse_target},
      scan::{by_value::scan_head, find_head_end},
    },
    validate::validate_request,
  };

  /// What a [`TargetUri`] formats as, written into a fixed buffer: the bare
  /// `no_std` tier these tests also run on has no allocator to format into.
  struct Rendered {
    bytes: [u8; 256],
    len: usize,
  }

  impl Rendered {
    /// `args`, formatted.
    fn new(args: core::fmt::Arguments<'_>) -> Self {
      let mut out = Self {
        bytes: [0; 256],
        len: 0,
      };
      core::fmt::write(&mut out, args).unwrap();
      out
    }

    /// What `uri`'s `Display` writes.
    fn of(uri: &TargetUri<'_>) -> Self {
      Self::new(format_args!("{uri}"))
    }

    fn as_str(&self) -> &str {
      core::str::from_utf8(&self.bytes[..self.len]).unwrap()
    }
  }

  impl core::fmt::Write for Rendered {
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

  /// Runs a request head literal through the receive path a server connection
  /// runs one through, `find_head_end`, then `scan_head`, the §3 codec and
  /// request validation, and reconstructs its target URI the way
  /// [`target_uri`]'s documentation tells a server to, over `scheme`.
  ///
  /// The `Host` value is converted with `unwrap` where that documentation
  /// writes `ok`: it says the conversion drops nothing on such a head, and
  /// this is where every fixture is held to that.
  fn reconstruct<'h>(head: &'h [u8], scheme: &'h str) -> TargetUri<'h> {
    assert_eq!(
      find_head_end(head, 0).unwrap(),
      Some(head.len()),
      "the literal is not exactly one complete head block"
    );
    let view = scan_head(head).unwrap();
    let line = view.request_line().unwrap();
    validate_request(&line, &view).expect("a head a server connection hands out");
    let host = view
      .header("host")
      .map(|value| core::str::from_utf8(value).unwrap());
    target_uri(&line.target, host, scheme)
  }

  /// The three parts of `uri`, to compare in one assertion.
  fn parts<'a>(uri: &TargetUri<'a>) -> (&'a str, &'a str, &'a str) {
    (uri.scheme(), uri.authority(), uri.path_and_query())
  }

  // RFC 9112 §3.3's Example 1, reproduced exactly: an origin-form GET with a
  // `Host` of `www.example.org`, received over a secure connection, has the
  // target URI `https://www.example.org/pub/WWW/TheProject.html`.
  #[test]
  fn rfc_9112_example_1() {
    let uri = reconstruct(
      b"GET /pub/WWW/TheProject.html HTTP/1.1\r\nHost: www.example.org\r\n\r\n",
      "https",
    );
    assert_eq!(
      parts(&uri),
      ("https", "www.example.org", "/pub/WWW/TheProject.html")
    );
    assert_eq!(
      Rendered::of(&uri).as_str(),
      "https://www.example.org/pub/WWW/TheProject.html"
    );
  }

  // Example 2: a server-wide OPTIONS with a `Host` of `www.example.org:8080`,
  // received over an insecure connection, has the target URI
  // `http://www.example.org:8080`, with an empty path and query.
  #[test]
  fn rfc_9112_example_2() {
    let uri = reconstruct(
      b"OPTIONS * HTTP/1.1\r\nHost: www.example.org:8080\r\n\r\n",
      "http",
    );
    assert_eq!(parts(&uri), ("http", "www.example.org:8080", ""));
    assert_eq!(Rendered::of(&uri).as_str(), "http://www.example.org:8080");
  }

  // RFC 9112 §3.2.2: an origin server MUST ignore the `Host` of an absolute-form
  // request and use the request-target's host information, and §3.3 makes the
  // target URI the request-target, its scheme included. Neither the `Host`
  // value nor the connection's scheme is used.
  #[test]
  fn an_absolute_form_target_ignores_host_and_the_connection_scheme() {
    let uri = reconstruct(
      b"GET http://origin.example:8080/p?q HTTP/1.1\r\nHost: other.example\r\n\r\n",
      "https",
    );
    assert_eq!(parts(&uri), ("http", "origin.example:8080", "/p?q"));
    assert_eq!(
      Rendered::of(&uri).as_str(),
      "http://origin.example:8080/p?q"
    );
  }

  // §3.3: the authority-form target is the authority, and its path and query
  // are empty. RFC 9112 §3.2.3's own CONNECT example, whose `Host` differs from
  // the target by the port the target adds.
  #[test]
  fn an_authority_form_target_is_the_authority() {
    let uri = reconstruct(
      b"CONNECT www.example.com:80 HTTP/1.1\r\nHost: www.example.com\r\n\r\n",
      "http",
    );
    assert_eq!(parts(&uri), ("http", "www.example.com:80", ""));
    assert_eq!(Rendered::of(&uri).as_str(), "http://www.example.com:80");
  }

  // §3.3: no `Host` field, or one with an empty value, is the empty authority.
  // A request without `Host` validates on HTTP/1.0 alone, since RFC 9112 §3.2
  // makes the field a MUST of HTTP/1.1; an empty value, and one of nothing but
  // OWS, which is no part of a value, validate on both.
  #[test]
  fn a_missing_or_empty_host_is_the_empty_authority() {
    for head in [
      b"GET /p HTTP/1.0\r\n\r\n".as_slice(),
      b"GET /p HTTP/1.1\r\nHost:\r\n\r\n",
      b"GET /p HTTP/1.1\r\nHost: \t \r\n\r\n",
      b"GET /p HTTP/1.0\r\nHost:\r\n\r\n",
    ] {
      let uri = reconstruct(head, "http");
      assert_eq!(parts(&uri), ("http", "", "/p"), "{}", head.escape_ascii());
      // Recombined, it is no `http` URI at all, which is the case §3.3 leaves to
      // the server.
      assert_eq!(
        Rendered::of(&uri).as_str(),
        "http:///p",
        "{}",
        head.escape_ascii()
      );
    }
  }

  // §3.3: an absolute-form target is the target URI, so the three parts
  // recombine into the URI the request carried, byte for byte, on every
  // absolute-form URI the parser accepts. Neither the `Host` value nor the
  // scheme passed here appears in the result.
  #[test]
  fn an_absolute_form_target_recombines_into_itself() {
    for &uri in ACCEPTED_ABSOLUTE_URIS {
      let target = parse_target(uri.as_bytes(), 0).unwrap();
      let reconstructed = target_uri(&target, Some("ignored.example"), "ftp");
      assert_eq!(Rendered::of(&reconstructed).as_str(), uri, "{uri}");
    }
  }

  // An `Absolute` the parser would not have produced, with no `://` to split
  // at, gets the caller's scheme and empty parts, and its `Host` is still not
  // used.
  #[test]
  fn a_hand_built_target_that_does_not_split() {
    let target = Target::Absolute { uri: "example.com" };
    let uri = target_uri(&target, Some("h"), "https");
    assert_eq!(parts(&uri), ("https", "", ""));
  }

  // `Debug` prints the three parts' lengths and no part, compact and pretty
  // alike: the host, the path and the query are the request's. The control is
  // `Display` over the same value, which does print all three, so each marker
  // is there to be found and `Debug` is what leaves it out.
  #[test]
  fn debug_prints_lengths_and_no_part() {
    const MARKERS: [&str; 3] = ["HOST-MARKER", "PATH-MARKER", "QUERY-MARKER"];
    let uri = reconstruct(
      b"GET /PATH-MARKER?QUERY-MARKER HTTP/1.1\r\nHost: HOST-MARKER.example\r\n\r\n",
      "https",
    );
    let shown = Rendered::of(&uri);
    for marker in MARKERS {
      assert!(
        shown.as_str().contains(marker),
        "{marker} is not in the control: {}",
        shown.as_str()
      );
    }
    for debug in [
      Rendered::new(format_args!("{uri:?}")),
      Rendered::new(format_args!("{uri:#?}")),
    ] {
      for marker in MARKERS {
        assert!(
          !debug.as_str().contains(marker),
          "{marker} in {}",
          debug.as_str()
        );
      }
    }
    assert_eq!(
      Rendered::new(format_args!("{uri:?}")).as_str(),
      "TargetUri { scheme_len: 5, authority_len: 19, path_and_query_len: 25, .. }"
    );
  }
}
