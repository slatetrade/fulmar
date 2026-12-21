//! RFC 9112 §3 `request-line = method SP request-target SP HTTP-version`.
//!
//! Strict single-SP parsing: §3 allows a recipient to accept "any amount of
//! whitespace" in place of the two SPs, and that leniency is deliberately not
//! taken here — a recipient that disagrees with a stricter one downstream about
//! where a field ends is the request-smuggling primitive.

use super::{
  StartLine, malformed, split_before_sp, strip_crlf,
  swar::{self, is_token_fast},
  unchecked,
  version::{Version, parse_version},
};
use crate::{
  error::H1Error,
  grammar::{is_valid_authority, is_valid_path_and_query, is_valid_query},
};

/// RFC 9112 §3.2 `request-target`, classified by form.
///
/// Pairing a form with a method — `authority-form` is CONNECT's (§3.2.3),
/// `asterisk-form` is server-wide OPTIONS' (§3.2.4) — is a message-level rule
/// enforced by head validation. Parsing only classifies.
///
/// Deliberately NOT `#[non_exhaustive]`, unlike [`Item`](crate::Item) and
/// [`StartLine`](crate::StartLine). §3.2 closes this set —
/// `request-target = origin-form / absolute-form / authority-form /
/// asterisk-form` — so a fifth variant would be a change to HTTP/1.1 rather than
/// to this crate. A consumer matches all four exhaustively and gets a compile
/// error if it forgets one, which is what routing code wants.
///
/// [`scheme`](Self::scheme), [`authority`](Self::authority) and
/// [`path_and_query`](Self::path_and_query) hand out the parts each form
/// carries, and [`target_uri`](crate::target_uri) reconstructs the RFC 9112
/// §3.3 target URI from them.
///
/// # The derived equality compares SPELLINGS, and RFC 9110 §4.2.3 does not
///
/// `Eq`/`PartialEq` here compare the target as the sender wrote it, byte for
/// byte. That is not URI equivalence, and §4.2.3 is the section it disagrees
/// with: scheme-based normalization omits a port equal to the scheme's
/// default, makes an empty path equivalent to `/` outside an OPTIONS target,
/// and equates an unreserved character with its percent-encoded octet. On case
/// it is explicit — "The scheme and host are case-insensitive and normally
/// provided in lowercase; all other components are compared in a
/// case-sensitive manner." The section then prints three URIs it calls
/// equivalent — `http://example.com:80/~smith/home.html`,
/// `http://EXAMPLE.com/%7Esmith/home.html` and
/// `http://EXAMPLE.com:/%7esmith/home.html` — and this derive answers `false`
/// for every pair of them.
///
/// The derive is kept, and what it is FOR is the narrow question: whether two
/// requests carried the same bytes in the same form. §4.2.3 leaves the
/// comparison open — "HTTP does not require the use of a specific method for
/// determining equivalence." — and a normalising `PartialEq` would have to
/// pick one, over a `&str` this crate parses and does not decode. A caller
/// deciding that two requests address the same resource normalizes first, on
/// §4.2.3's rules, and does not ask `==`.
#[derive(Copy, Clone, Eq, PartialEq)]
pub enum Target<'a> {
  /// §3.2.1 `origin-form`: absolute path plus optional query, the form of an
  /// ordinary request to an origin server.
  Origin {
    /// Path and query, leading `/` included.
    path_and_query: &'a str,
  },
  /// §3.2.2 `absolute-form`: a complete `http`/`https` URI, which a request
  /// through a proxy must use.
  Absolute {
    /// The whole URI, scheme included.
    uri: &'a str,
  },
  /// §3.2.3 `authority-form`: host and optional port, nothing else.
  Authority {
    /// The `host[:port]` authority; RFC 9110 §7.2 leaves no room for userinfo.
    host_port: &'a str,
  },
  /// §3.2.4 `asterisk-form`: a bare `*`, addressing the server rather than a
  /// resource.
  Asterisk,
}

impl core::fmt::Debug for Target<'_> {
  /// The form's name and, for the three forms that carry text, the text's
  /// length; never the text: the path and query can carry a token, and the
  /// authority is the request's host.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    match *self {
      Self::Origin { path_and_query } => f
        .debug_struct("Origin")
        .field("path_and_query_len", &path_and_query.len())
        .finish_non_exhaustive(),
      Self::Absolute { uri } => f
        .debug_struct("Absolute")
        .field("uri_len", &uri.len())
        .finish_non_exhaustive(),
      Self::Authority { host_port } => f
        .debug_struct("Authority")
        .field("host_port_len", &host_port.len())
        .finish_non_exhaustive(),
      Self::Asterisk => f.write_str("Asterisk"),
    }
  }
}

/// The parts a request-target carries, borrowed from the request-line and
/// exactly as sent.
///
/// An absolute-form target is split where the parser split it while validating
/// it, by the same two functions: at its first `://`, then at the first `/` or
/// `?` after that. So on a target this crate parsed the split cannot fail, and
/// every part is one the parser held to its grammar. The accessors split and do
/// not validate: an `Absolute` built by hand is split as it stands, and one
/// whose `uri` has no `://` the parser would split at answers `None` from all
/// three.
impl<'a> Target<'a> {
  /// The absolute-form URI's scheme, as sent. `None` for the other three forms,
  /// which carry none: RFC 9112 §3.3 gives them the scheme of the connection,
  /// which [`target_uri`](crate::target_uri) takes from its caller.
  ///
  /// The parser admits `http` and `https` in any case, since RFC 3986 §3.1
  /// makes a scheme case-insensitive, and this is the case the sender wrote.
  /// RFC 9110 §4.2.3: "The scheme and host are case-insensitive and normally
  /// provided in lowercase; all other components are compared in a
  /// case-sensitive manner." A caller comparing a scheme compares it with
  /// `eq_ignore_ascii_case`.
  pub fn scheme(&self) -> Option<&'a str> {
    match *self {
      Self::Absolute { uri } => split_absolute(uri).map(|(scheme, _, _)| scheme),
      Self::Origin { .. } | Self::Authority { .. } | Self::Asterisk => None,
    }
  }

  /// The authority: the absolute-form URI's, or the authority-form
  /// `host_port`, as sent. `None` for origin-form and asterisk-form, which carry
  /// none: RFC 9112 §3.3 gives them the `Host` field value, which
  /// [`target_uri`](crate::target_uri) takes from its caller.
  ///
  /// For absolute-form this is the host information RFC 9112 §3.2.2 has a
  /// server use in place of the `Host` field. It is never empty on a target the
  /// parser produced: RFC 9110 §4.2.1 and §4.2.2 make an `http` or `https` URI
  /// with an empty host invalid, and the parser refuses one.
  pub fn authority(&self) -> Option<&'a str> {
    match *self {
      Self::Absolute { uri } => split_absolute(uri).map(|(_, authority, _)| authority),
      Self::Authority { host_port } => Some(host_port),
      Self::Origin { .. } | Self::Asterisk => None,
    }
  }

  /// The path and query: the origin-form `path_and_query`, or all that follows
  /// the absolute-form authority, as sent. `None` for authority-form and
  /// asterisk-form, whose combined path and query RFC 9112 §3.3 makes empty.
  ///
  /// After an absolute-form authority it is empty (`http://h`), a path with an
  /// optional query (`http://h/p?q`), or a bare query (`http://h?q`). RFC 9110
  /// §4.2.3 makes the empty path the same as `/`: "When not being used as the
  /// target of an OPTIONS request, an empty path component is equivalent to an
  /// absolute path of `/`, so the normal form is to provide a path of `/`
  /// instead." So a router reads `""` as `/`, and a leading `?` as `/` with the
  /// query behind it. The OPTIONS that sentence excepts is the server-wide one:
  /// RFC 9112 §3.2.4 has the last proxy forward an `OPTIONS` to `http://h` as
  /// `OPTIONS *`.
  pub fn path_and_query(&self) -> Option<&'a str> {
    match *self {
      Self::Origin { path_and_query } => Some(path_and_query),
      Self::Absolute { uri } => split_absolute(uri).map(|(_, _, rest)| rest),
      Self::Authority { .. } | Self::Asterisk => None,
    }
  }
}

/// A parsed RFC 9112 §3 request-line, borrowed from the line it was parsed
/// from.
#[derive(Copy, Clone)]
pub struct RequestLine<'a> {
  /// The method: a validated token, compared case-SENSITIVELY (RFC 9110 §9.1).
  pub method: &'a str,
  /// The request-target, classified by form.
  pub target: Target<'a>,
  /// The announced HTTP version.
  pub version: Version,
}

impl core::fmt::Debug for RequestLine<'_> {
  /// The version, the target through its own `Debug`, which prints lengths, and
  /// the method when it is a `token`, which cannot carry a line break and is
  /// not secret; the method's length otherwise. The fields are public, so a
  /// caller can build a line whose method the parser never checked, and such a
  /// method may hold a path or a token. Never the target's text.
  fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
    let token = is_token_fast(self.method.as_bytes());
    let mut debug = f.debug_struct("RequestLine");
    if token {
      debug.field("method", &self.method);
    } else {
      debug.field("method_len", &self.method.len());
    }
    debug
      .field("target", &self.target)
      .field("version", &self.version);
    if token {
      debug.finish()
    } else {
      debug.finish_non_exhaustive()
    }
  }
}

/// Parses one complete request-line, its terminating CRLF included.
///
/// `line` is exactly the bytes up to and including that CRLF. Offsets in the
/// errors are relative to the start of `line`, so a caller scanning a whole
/// head rebases them onto the head.
///
/// Rejects, all `Malformed` at the offset of the offending byte: a method that
/// is not a token, whitespace other than the two single SPs, a request-target
/// that fails its form's grammar, a bare CR or LF inside the line, and a
/// missing CRLF terminator.
///
/// The one exception is the version. RFC 9112 §2.3 spells `HTTP-name` as
/// `%s"HTTP"`, i.e. case-SENSITIVE, so `http/1.1` is a grammar violation like
/// any other; a well-formed `HTTP/<DIGIT>.<DIGIT>` outside 1.x — `HTTP/0.9`,
/// `HTTP/2.0` — is `VersionNotSupported`, which a server driver answers with
/// 505 rather than 400.
// The head scanner delimits this line but deliberately does not parse it:
// request against response is the connection's context, not the scanner's, so
// the connection runs this codec over `HeadView::start_line_bytes`.
pub(crate) fn parse_request_line(line: &[u8]) -> Result<RequestLine<'_>, H1Error> {
  let body = strip_crlf(line, StartLine::Request)?;
  parse_request_line_body(body)
}

/// Parses an already CRLF-delimited request-line body (without its trailing
/// CRLF).
#[inline]
pub(crate) fn parse_request_line_body(body: &[u8]) -> Result<RequestLine<'_>, H1Error> {
  if let Some((method, path_and_query)) = unchecked::match_get_root_h11_body(body) {
    return Ok(RequestLine {
      method,
      target: Target::Origin { path_and_query },
      version: Version::Http11,
    });
  }

  let (method, after_method) = if let Some(pair) = unchecked::strip_common_method(body) {
    pair
  } else {
    let Some((method_bytes, after_method)) = split_before_sp(body) else {
      return Err(malformed(
        body.len(),
        "request-line has no SP after the method",
      ));
    };
    (parse_method(method_bytes)?, after_method)
  };

  if let Some((path_and_query, version)) = unchecked::match_root_h11_or_h10(after_method) {
    return Ok(RequestLine {
      method,
      target: Target::Origin { path_and_query },
      version,
    });
  }

  let target_at = method.len().saturating_add(1);
  if let Some(h11_target) = after_method.strip_suffix(b" HTTP/1.1") {
    match unchecked::scan_strict_origin_fast(h11_target) {
      unchecked::StrictOriginScan::Complete(path_and_query) => {
        return Ok(RequestLine {
          method,
          target: Target::Origin { path_and_query },
          version: Version::Http11,
        });
      }
      unchecked::StrictOriginScan::NotOrigin => {
        let Some((target_bytes, version_bytes)) = split_before_sp(after_method) else {
          return Err(malformed(
            body.len(),
            "request-line has no SP after the request-target",
          ));
        };
        let target = parse_target_general(target_bytes, target_at)?;
        if target_bytes.len() == h11_target.len() {
          return Ok(RequestLine {
            method,
            target,
            version: Version::Http11,
          });
        }
        let version_at = target_at
          .saturating_add(target_bytes.len())
          .saturating_add(1);
        let version = parse_version(version_bytes, version_at)?;
        return Ok(RequestLine {
          method,
          target,
          version,
        });
      }
      unchecked::StrictOriginScan::Prefix(prefix) => {
        let stop = prefix.stop();
        // Every byte in `after_method[..stop]` is either leading `/` or an
        // `is_origin_fast_byte` (never SP), so the first SP cannot precede `stop`.
        let sp_tail = after_method.get(stop..).unwrap_or_default();
        let Some(sp_rel) = swar::find_byte(sp_tail, b' ') else {
          return Err(malformed(
            body.len(),
            "request-line has no SP after the request-target",
          ));
        };
        let sp = stop.saturating_add(sp_rel);
        if sp == h11_target.len() {
          // Only validate the suffix `stop..h11_target.len()`, reusing the
          // already-proven ASCII origin prefix in one pass.
          let target = finish_strict_origin_prefix(prefix, h11_target.len(), target_at)?;
          return Ok(RequestLine {
            method,
            target,
            version: Version::Http11,
          });
        }
        // An embedded SP appeared inside `h11_target`: preserve exact
        // target-then-version error precedence without revalidating `..stop`.
        let target = if sp == stop {
          Target::Origin {
            path_and_query: prefix.as_str(),
          }
        } else {
          finish_strict_origin_prefix(prefix, sp, target_at)?
        };
        let version_bytes = after_method.get(sp.saturating_add(1)..).unwrap_or_default();
        let version_at = target_at.saturating_add(sp).saturating_add(1);
        let version = parse_version(version_bytes, version_at)?;
        return Ok(RequestLine {
          method,
          target,
          version,
        });
      }
    }
  }

  let Some((target_bytes, version_bytes)) = split_before_sp(after_method) else {
    return Err(malformed(
      body.len(),
      "request-line has no SP after the request-target",
    ));
  };
  let target = parse_target(target_bytes, target_at)?;

  let version_at = target_at
    .saturating_add(target_bytes.len())
    .saturating_add(1);
  let version = parse_version(version_bytes, version_at)?;

  Ok(RequestLine {
    method,
    target,
    version,
  })
}

/// RFC 9110 §9.1 `method = token`, case-sensitive and never empty.
///
/// Visible to the module so `head::encode` validates an outbound method with
/// the same function that reads an inbound one: one rule and one diagnostic
/// vocabulary per element, in both directions.
#[inline]
pub(super) fn parse_method(bytes: &[u8]) -> Result<&str, H1Error> {
  if let Some(method) = unchecked::match_known_method(bytes) {
    return Ok(method);
  }
  if bytes.is_empty() {
    return Err(malformed(0, "empty method"));
  }
  unchecked::parse_token_str(bytes).map_err(|at| malformed(at, "method is not a token"))
}

/// Classifies and validates the request-target (RFC 9112 §3.2). `at` is the
/// offset of `bytes` within the line.
///
/// A target that fails its form's grammar is reported at its first byte: the
/// grammar validators are predicates over the whole element, so the element,
/// not a byte inside it, is what the parser can name.
///
/// Visible to the module because `head::encode` validates an outbound target by
/// running this over the bytes it is about to write and requiring the same form
/// back — the sender's classification checked against the reading every
/// recipient will make of it, rather than against a second copy of the grammar.
pub(super) fn parse_target(bytes: &[u8], at: usize) -> Result<Target<'_>, H1Error> {
  match unchecked::scan_strict_origin_fast(bytes) {
    unchecked::StrictOriginScan::Complete(path_and_query) => Ok(Target::Origin { path_and_query }),
    unchecked::StrictOriginScan::Prefix(prefix) => {
      finish_strict_origin_prefix(prefix, bytes.len(), at)
    }
    unchecked::StrictOriginScan::NotOrigin => parse_target_general(bytes, at),
  }
}

/// Validates only the uninspected suffix `prefix.stop()..end` of an
/// `origin-form` target whose leading `..prefix.stop()` prefix is already
/// proven ASCII `origin-form` (`b'/'` followed by literal `QUERY` bytes).
#[inline]
fn finish_strict_origin_prefix<'a>(
  prefix: unchecked::StrictOriginPrefix<'a>,
  end: usize,
  at: usize,
) -> Result<Target<'a>, H1Error> {
  let (full, suffix) = prefix
    .finish_utf8_up_to(end)
    .map_err(|off| malformed(at.saturating_add(off), "request-target is not valid UTF-8"))?;
  if is_valid_query(suffix) {
    Ok(Target::Origin {
      path_and_query: full,
    })
  } else {
    Err(malformed(at, "invalid origin-form request-target"))
  }
}

/// General RFC 9112 §3.2 request-target classifier and validator (handling
/// asterisk-form, absolute-form, authority-form, and non-origin syntax errors).
fn parse_target_general(bytes: &[u8], at: usize) -> Result<Target<'_>, H1Error> {
  let target = as_str(bytes, at, "request-target is not valid UTF-8")?;
  if target.is_empty() {
    return Err(malformed(at, "empty request-target"));
  }
  if target.starts_with('/') {
    return if is_valid_path_and_query(target) {
      Ok(Target::Origin {
        path_and_query: target,
      })
    } else {
      Err(malformed(at, "invalid origin-form request-target"))
    };
  }
  // §3.2.4 asterisk-form is exactly one `*` — an exact match, not a prefix, is
  // what separates it from a target that merely starts with one.
  if target == "*" {
    return Ok(Target::Asterisk);
  }
  // §3.2.2 absolute-form, classified by the split the `Target` accessors repeat.
  if let Some((scheme, after_scheme)) = split_scheme(target) {
    return parse_absolute(target, scheme, after_scheme, at);
  }
  if is_valid_authority(target) {
    Ok(Target::Authority { host_port: target })
  } else {
    Err(malformed(at, "invalid authority-form request-target"))
  }
}

/// RFC 9112 §3.2.2 `absolute-form`: `scheme "://" authority [path ["?" query]]`.
///
/// Only `http` and `https` name a target this core can serve (RFC 9110 §4.2),
/// and RFC 3986 §3.1 makes the scheme ASCII case-insensitive.
fn parse_absolute<'a>(
  uri: &'a str,
  scheme: &str,
  after_scheme: &'a str,
  at: usize,
) -> Result<Target<'a>, H1Error> {
  if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
    return Err(malformed(
      at,
      "absolute-form scheme is neither http nor https",
    ));
  }
  // Past the scheme and the three bytes of `://`.
  let authority_at = at.saturating_add(scheme.len()).saturating_add(3);
  let Some((authority, rest)) = split_authority(after_scheme) else {
    return Err(malformed(
      authority_at,
      "invalid absolute-form request-target",
    ));
  };
  if !is_valid_authority(authority) {
    return Err(malformed(
      authority_at,
      "invalid authority in absolute-form request-target",
    ));
  }
  // What follows an authority is nothing, a path (with an optional query), or
  // a bare query — `http://host?q` has no path to borrow, so its query is
  // validated on its own.
  let valid_rest = match rest.strip_prefix('?') {
    Some(query) => is_valid_query(query),
    None => rest.is_empty() || is_valid_path_and_query(rest),
  };
  if !valid_rest {
    return Err(malformed(
      authority_at.saturating_add(authority.len()),
      "invalid path or query in absolute-form request-target",
    ));
  }
  Ok(Target::Absolute { uri })
}

/// Splits an absolute-form target into its scheme, its authority and all that
/// follows the authority: the parser's two splits, in the parser's order.
///
/// `None` when the target has no `://` that [`split_scheme`] would split at,
/// which no target the parser classified as absolute-form lacks.
fn split_absolute(uri: &str) -> Option<(&str, &str, &str)> {
  let (scheme, after_scheme) = split_scheme(uri)?;
  let (authority, rest) = split_authority(after_scheme)?;
  Some((scheme, authority, rest))
}

/// Splits a request-target at the `://` that ends an absolute-form scheme, into
/// the scheme and all that follows the `://`.
///
/// `None` when there is no `://`, or when a `/` comes before it: the `://` is
/// then data inside a path rather than a scheme delimiter, and the target is
/// not a URI. The parser classifies a target as absolute-form by this split, so
/// the accessors that split a stored one again cannot disagree with it.
fn split_scheme(target: &str) -> Option<(&str, &str)> {
  let (scheme, after_scheme) = target.split_once("://")?;
  if scheme.contains('/') {
    return None;
  }
  Some((scheme, after_scheme))
}

/// Splits what follows an absolute-form `://` into the authority and the rest,
/// which is empty, a path with an optional query, or a bare query.
///
/// The authority ends at the first `/` or `?`, or at the end of the target. RFC
/// 3986 §3.2 also ends it at a `#`, which no request-target carries: RFC 9112
/// §3.2's four forms admit no fragment. Both delimiters are ASCII, so the
/// index found is always a char boundary and the split cannot fail; `None` is
/// what it would answer if it could.
fn split_authority(after_scheme: &str) -> Option<(&str, &str)> {
  let end = after_scheme.find(['/', '?']).unwrap_or(after_scheme.len());
  after_scheme.split_at_checked(end)
}

/// Borrows `bytes` as a `str`. `at` is the offset of `bytes` within the line,
/// so a non-UTF-8 byte is reported at its own position.
pub(super) fn as_str<'a>(
  bytes: &'a [u8],
  at: usize,
  what: &'static str,
) -> Result<&'a str, H1Error> {
  core::str::from_utf8(bytes).map_err(|e| malformed(at.saturating_add(e.valid_up_to()), what))
}

/// Absolute-form URIs the parser accepts: every one this crate's own tests hand
/// it, RFC 9112's own two examples, and the shapes the split has to get right.
///
/// Shared with the tests of `target_uri`, so the split is pinned on each of
/// these here and the recombination on each of them there.
#[cfg(test)]
pub(super) const ACCEPTED_ABSOLUTE_URIS: &[&str] = &[
  // From the tests that already feed the parser one: this module's, the
  // connection's, the head encoder's, validation's, and the integration
  // suites'.
  "http://example.com/p?q",
  "http://example.com/",
  "http://example.com/chat",
  "http://example.com/r",
  "http://h/a%41?q=%41",
  "http://h?q=%41",
  "http://ex%41mple.com/a",
  "http://[2001:db8::1]/x",
  // RFC 9112 §3.2.2's absolute-form example, and §3.2.4's server-wide OPTIONS
  // in absolute-form, whose path is empty.
  "http://www.example.org/pub/WWW/TheProject.html",
  "http://www.example.org:8001",
  // No path, a bare query, a path and a query, a port, an IPv6 literal with a
  // port, an upper-case scheme, `https`, a `://` inside the path, and a `/`
  // inside a bare query.
  "http://h",
  "http://h?q",
  "http://h/p?q",
  "http://h:8080/p",
  "http://[::1]:8080/p",
  "HTTP://h/p",
  "https://h/",
  "http://h/p://x",
  "http://h?q=/x",
];

#[cfg(test)]
mod tests {
  use super::*;
  use crate::grammar::is_token;

  // RFC 9112 §3.2.1-§3.2.4 and §3.3: the scheme, the authority and the path and
  // query each form carries, and `None` for each it does not.
  #[test]
  fn each_form_hands_out_its_parts() {
    fn parts(line: &[u8]) -> (Option<&str>, Option<&str>, Option<&str>) {
      let target = parse_request_line(line).unwrap().target;
      (target.scheme(), target.authority(), target.path_and_query())
    }
    assert_eq!(
      parts(b"GET /where?q=now HTTP/1.1\r\n"),
      (None, None, Some("/where?q=now"))
    );
    assert_eq!(
      parts(b"GET http://www.example.org/where?q=now HTTP/1.1\r\n"),
      (Some("http"), Some("www.example.org"), Some("/where?q=now"))
    );
    assert_eq!(
      parts(b"CONNECT www.example.com:80 HTTP/1.1\r\n"),
      (None, Some("www.example.com:80"), None)
    );
    assert_eq!(parts(b"OPTIONS * HTTP/1.1\r\n"), (None, None, None));
  }

  // RFC 9112 §3.2.2 with RFC 3986 §3.2: the absolute-form, split at its `://`
  // and at the first `/` or `?` after it, on each shape that split has to get
  // right, with every part asserted on its own.
  #[test]
  fn the_absolute_form_splits_into_three_parts() {
    for (uri, scheme, authority, path_and_query) in [
      ("http://h", "http", "h", ""),
      ("http://h?q", "http", "h", "?q"),
      ("http://h/p?q", "http", "h", "/p?q"),
      ("http://h:8080/p", "http", "h:8080", "/p"),
      ("http://[::1]:8080/p", "http", "[::1]:8080", "/p"),
      ("HTTP://h/p", "HTTP", "h", "/p"),
      ("https://h/", "https", "h", "/"),
      ("http://h/p://x", "http", "h", "/p://x"),
      ("http://h?q=/x", "http", "h", "?q=/x"),
    ] {
      let target = parse_target(uri.as_bytes(), 0).unwrap();
      assert_eq!(target, Target::Absolute { uri }, "{uri}");
      assert_eq!(target.scheme(), Some(scheme), "{uri}");
      assert_eq!(target.authority(), Some(authority), "{uri}");
      assert_eq!(target.path_and_query(), Some(path_and_query), "{uri}");
    }
  }

  // The accessors' split is the parser's own, so on every absolute-form URI the
  // parser accepts, the three parts recombine into the URI byte for byte, and
  // each is the part the parser held to the grammar: a scheme of `http` or
  // `https` in any case (RFC 9110 §4.2, RFC 3986 §3.1), a host and an optional
  // port with no userinfo (RFC 3986 §3.2.2 and §3.2.3, RFC 9110 §4.2.4), and
  // behind them nothing, a path with an optional query, or a bare query (RFC
  // 3986 §3.3 and §3.4).
  #[test]
  fn the_split_is_the_one_the_parser_validated() {
    for &uri in ACCEPTED_ABSOLUTE_URIS {
      let target = parse_target(uri.as_bytes(), 0).unwrap();
      assert_eq!(target, Target::Absolute { uri }, "{uri}");
      let (Some(scheme), Some(authority), Some(rest)) =
        (target.scheme(), target.authority(), target.path_and_query())
      else {
        panic!("{uri}: an absolute-form target the parser accepted did not split");
      };
      assert_eq!(
        uri
          .strip_prefix(scheme)
          .and_then(|after| after.strip_prefix("://"))
          .and_then(|after| after.strip_prefix(authority)),
        Some(rest),
        "{uri}"
      );
      assert!(
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https"),
        "{uri}"
      );
      assert!(is_valid_authority(authority), "{uri}");
      let valid_rest = match rest.strip_prefix('?') {
        Some(query) => is_valid_query(query),
        None => rest.is_empty() || is_valid_path_and_query(rest),
      };
      assert!(valid_rest, "{uri}");
    }
  }

  // The accessors split and do not validate. A target built by hand whose `uri`
  // has no `://`, or a `/` before one, is not one the parser would call
  // absolute-form, and answers `None` from all three; one whose scheme the
  // parser would refuse is split all the same.
  #[test]
  fn a_hand_built_absolute_target_is_split_and_not_validated() {
    for uri in ["example.com", "a/b://c", ""] {
      let target = Target::Absolute { uri };
      assert_eq!(
        (target.scheme(), target.authority(), target.path_and_query()),
        (None, None, None),
        "{uri:?}"
      );
    }
    let ftp = Target::Absolute { uri: "ftp://h/p" };
    assert_eq!(
      (ftp.scheme(), ftp.authority(), ftp.path_and_query()),
      (Some("ftp"), Some("h"), Some("/p"))
    );
  }

  // A request-line carries the request's target and so its host, path and query,
  // which can hold a token. `Debug` of the line and of its target shows the form,
  // the method, the version and the target's length, never the target: not as
  // text and not as a decimal list, compact or pretty. The method is a `token`
  // and prints, as the version does.
  #[test]
  fn debug_prints_the_form_and_lengths_and_no_target_text() {
    use crate::debug_probe::{Rendered, assert_withholds_all};

    fn check(line: &[u8], target: &str, markers: &[&str]) {
      let parsed = parse_request_line(line).unwrap();
      assert_withholds_all(&parsed.target, line, markers);
      assert_withholds_all(&parsed, line, markers);
      assert_eq!(Rendered::debug(&parsed.target).as_str(), target);
      assert_eq!(
        Rendered::debug(&parsed).as_str(),
        Rendered::new(format_args!(
          "RequestLine {{ method: {:?}, target: {target}, version: Http11 }}",
          parsed.method
        ))
        .as_str()
      );
    }

    // The target texts are 25 bytes (`/PATH-MARKER?QUERY-MARKER`), 38
    // (`http://HOST-MARKER.example/PATH-MARKER`) and 23
    // (`HOST-MARKER.example:443`).
    check(
      b"GET /PATH-MARKER?QUERY-MARKER HTTP/1.1\r\n",
      "Origin { path_and_query_len: 25, .. }",
      &["PATH-MARKER", "QUERY-MARKER"],
    );
    check(
      b"GET http://HOST-MARKER.example/PATH-MARKER HTTP/1.1\r\n",
      "Absolute { uri_len: 38, .. }",
      &["HOST-MARKER", "PATH-MARKER"],
    );
    check(
      b"CONNECT HOST-MARKER.example:443 HTTP/1.1\r\n",
      "Authority { host_port_len: 23, .. }",
      &["HOST-MARKER"],
    );
    check(b"OPTIONS * HTTP/1.1\r\n", "Asterisk", &[]);
  }

  // The fields of a `RequestLine` are public, so a caller can build one the
  // parser never saw, with a method that holds a path and a token (RFC 9110 §9.1
  // makes a method a `token`, and a space is not a `tchar`). `Debug` prints a
  // method only when it is a token and its length otherwise, so neither the line
  // nor the `StartLine` that holds it prints that path or token. The control is
  // a method that is a token, which prints.
  #[test]
  fn debug_prints_a_method_only_when_it_is_a_token() {
    use crate::{
      debug_probe::{Rendered, assert_withholds_all},
      event::StartLine,
    };

    const FORGED: &str = "GET /MARKER?x";
    let target = Target::Origin {
      path_and_query: "/",
    };

    let forged = RequestLine {
      method: FORGED,
      target,
      version: Version::Http11,
    };
    assert!(!is_token(FORGED.as_bytes()));
    assert_withholds_all(&forged, FORGED.as_bytes(), &["MARKER"]);
    assert_withholds_all(&StartLine::Request(forged), FORGED.as_bytes(), &["MARKER"]);
    // `"GET /MARKER?x"` is 13 bytes.
    assert_eq!(
      Rendered::debug(&forged).as_str(),
      "RequestLine { method_len: 13, target: Origin { path_and_query_len: 1, .. }, version: Http11, .. }"
    );

    // Not a token either: empty, and a line break.
    for (method, len) in [("", 0), ("GET\r\nX", 6)] {
      let line = RequestLine {
        method,
        target,
        version: Version::Http11,
      };
      assert_eq!(
        Rendered::debug(&line).as_str(),
        Rendered::new(format_args!(
          "RequestLine {{ method_len: {len}, target: Origin {{ path_and_query_len: 1, .. }}, version: Http11, .. }}"
        ))
        .as_str()
      );
    }

    // The control: a token prints as it always did.
    let patch = RequestLine {
      method: "PATCH",
      target,
      version: Version::Http11,
    };
    assert!(is_token(b"PATCH"));
    assert_eq!(
      Rendered::debug(&patch).as_str(),
      "RequestLine { method: \"PATCH\", target: Origin { path_and_query_len: 1, .. }, version: Http11 }"
    );
  }

  // RFC 9112 §3 + §3.2.1: `method SP request-target SP HTTP-version CRLF` over
  // an origin-form target.
  #[test]
  fn parses_origin_form() {
    let rl = parse_request_line(b"GET /chat?x=1 HTTP/1.1\r\n").unwrap();
    assert_eq!(rl.method, "GET");
    assert_eq!(
      rl.target,
      Target::Origin {
        path_and_query: "/chat?x=1"
      }
    );
    assert_eq!(rl.version, Version::Http11);
  }

  // RFC 9112 §3.2.1-§3.2.4: the four request-target forms.
  #[test]
  fn parses_all_four_target_forms() {
    assert!(matches!(
      parse_request_line(b"OPTIONS * HTTP/1.1\r\n")
        .unwrap()
        .target,
      Target::Asterisk
    ));
    assert!(matches!(
      parse_request_line(b"CONNECT example.com:443 HTTP/1.1\r\n")
        .unwrap()
        .target,
      Target::Authority {
        host_port: "example.com:443"
      }
    ));
    assert!(matches!(
      parse_request_line(b"GET http://example.com/p?q HTTP/1.1\r\n")
        .unwrap()
        .target,
      Target::Absolute { .. }
    ));
  }

  // RFC 9112 §2.3: `HTTP-version = HTTP-name "/" DIGIT "." DIGIT` with a
  // case-sensitive `HTTP-name`; RFC 9110 §15.6.6 for the unsupported ones.
  #[test]
  fn version_variants() {
    assert_eq!(
      parse_request_line(b"GET / HTTP/1.0\r\n").unwrap().version,
      Version::Http10
    );
    // RFC 9112 §2.3: higher minor is backwards-compatible → 1.1 semantics.
    assert_eq!(
      parse_request_line(b"GET / HTTP/1.7\r\n").unwrap().version,
      Version::Http11
    );
    assert!(parse_request_line(b"GET / HTTP/0.9\r\n").is_err());
    assert!(parse_request_line(b"GET / http/1.1\r\n").is_err());
    // A version outside 1.x is WELL FORMED grammar this core does not speak, so
    // it is `VersionNotSupported` — RFC 9110 §15.6.6's 505 — and not a malformed
    // start line. The distinction is what a server answers with, so the variant
    // is pinned rather than merely the failure: `is_err()` alone would pass on a
    // 400 for a message that deserves a 505.
    let unsupported = parse_request_line(b"GET / HTTP/2.0\r\n").unwrap_err();
    assert_eq!(unsupported, H1Error::VersionNotSupported);
    assert_eq!(
      unsupported.suggested_status(),
      crate::SuggestedStatus::VersionNotSupported
    );
  }

  // RFC 9112 §3: single SP only — the lenient whitespace MAY is not taken.
  #[test]
  fn rejects_whitespace_variants() {
    for bad in [
      b"GET  / HTTP/1.1\r\n".as_slice(), // double SP
      b"GET\t/ HTTP/1.1\r\n",            // HTAB separator
      b"GET / HTTP/1.1 \r\n",            // trailing SP
      b" GET / HTTP/1.1\r\n",            // leading SP
      b"GET /a b HTTP/1.1\r\n",          // SP in target
    ] {
      assert!(parse_request_line(bad).is_err(), "{bad:?}");
    }
  }

  // RFC 9110 §9.1 (`method = token`); RFC 9112 §3.2.1 with RFC 3986 §3.3-§3.5
  // (a fragment is never part of a request-target).
  #[test]
  fn rejects_malformed_methods_and_targets() {
    assert!(parse_request_line(b"GE T / HTTP/1.1\r\n").is_err());
    assert!(parse_request_line(b"G{}T / HTTP/1.1\r\n").is_err());
    assert!(parse_request_line(b" / HTTP/1.1\r\n").is_err()); // empty method
    assert!(parse_request_line(b"GET /\x7Fx HTTP/1.1\r\n").is_err()); // DEL in path
    assert!(parse_request_line(b"GET /a#f HTTP/1.1\r\n").is_err()); // fragment
  }

  // RFC 9112 §3: the offset locates the byte that broke the grammar, relative
  // to the start of the line.
  #[test]
  fn error_offsets_point_at_offender() {
    let e = parse_request_line(b"GET /a b HTTP/1.1\r\n").unwrap_err();
    let H1Error::Malformed(d) = e else { panic!() };
    // The SP at 6 ended the target early, so the version field starts at 7 —
    // at `b`, which is not `HTTP/`.
    assert_eq!(d.at(), 7);
  }

  #[test]
  fn long_origin_prefix_continuation_handles_pct_utf8_and_embedded_sp() {
    // Valid late `%20` after a long ASCII origin prefix on both HTTP/1.1 and HTTP/1.0.
    const PAD: usize = 512;
    let mut line = [b'a'; 5 + PAD + 3 + 11];
    line[..5].copy_from_slice(b"GET /");
    line[5 + PAD..5 + PAD + 3].copy_from_slice(b"%20");
    line[5 + PAD + 3..].copy_from_slice(b" HTTP/1.1\r\n");
    let parsed = parse_request_line(&line).unwrap();
    assert_eq!(parsed.version, Version::Http11);
    assert_eq!(
      parsed.target.path_and_query().map(str::len),
      Some(1 + PAD + 3)
    );

    line[5 + PAD + 3..].copy_from_slice(b" HTTP/1.0\r\n");
    let parsed_10 = parse_request_line(&line).unwrap();
    assert_eq!(parsed_10.version, Version::Http10);
    assert_eq!(
      parsed_10.target.path_and_query().map(str::len),
      Some(1 + PAD + 3)
    );

    // Invalid `%ZZ` reports target start offset (4).
    line[5 + PAD..5 + PAD + 3].copy_from_slice(b"%ZZ");
    line[5 + PAD + 3..].copy_from_slice(b" HTTP/1.1\r\n");
    let H1Error::Malformed(d) = parse_request_line(&line).unwrap_err() else {
      panic!("expected malformed");
    };
    assert_eq!(d.at(), 4);

    // Invalid UTF-8 after long ASCII prefix reports exact offending byte offset.
    line[5 + PAD] = 0xFF;
    line[5 + PAD + 1] = b'x';
    line[5 + PAD + 2] = b'y';
    let H1Error::Malformed(d) = parse_request_line(&line).unwrap_err() else {
      panic!("expected malformed");
    };
    assert_eq!(d.at(), 5 + PAD);

    // Embedded SP right after valid prefix reports version error at `sp + 1`.
    line[5 + PAD] = b' ';
    line[5 + PAD + 1] = b'b';
    line[5 + PAD + 2] = b'c';
    let H1Error::Malformed(d) = parse_request_line(&line).unwrap_err() else {
      panic!("expected malformed");
    };
    assert_eq!(d.at(), 5 + PAD + 1);

    // Invalid UTF-8 before embedded SP still takes precedence over version.
    line[5 + PAD] = 0x80;
    line[5 + PAD + 1] = b' ';
    line[5 + PAD + 2] = b'x';
    let H1Error::Malformed(d) = parse_request_line(&line).unwrap_err() else {
      panic!("expected malformed");
    };
    assert_eq!(d.at(), 5 + PAD);
  }
}
