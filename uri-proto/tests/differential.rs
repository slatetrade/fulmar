//! Differential equivalence suites against legacy `http-semantics` validators,
//! the RFC 3986 Appendix B oracle, and the F1/F2 byte-sweep and IPv6 corpora.

use std::collections::BTreeSet;
use uri_proto::{BufferTooSmall, Host, ResolveError, Uri, UriRef, validate};

/// Copied verbatim from `http-semantics/src/grammar/mod.rs:134-341` at `aa59cbb`,
/// with two `pub(super)` forwarders at the end for `is_valid_ipv6` and
/// `is_valid_ipvfuture`.
mod legacy {
  const fn is_path_byte(b: u8) -> bool {
    matches!(b,
      // unreserved
      b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
      // sub-delims
      | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
      // pchar extras + segment separator
      | b':' | b'@' | b'/')
  }

  pub fn is_valid_path_and_query(s: &str) -> bool {
    s.starts_with('/') && valid_pq_bytes(s.bytes(), false)
  }

  pub fn is_valid_query(s: &str) -> bool {
    valid_pq_bytes(s.bytes(), true)
  }

  const fn is_reg_name_byte(b: u8) -> bool {
    matches!(b,
      b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~'
      | b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'=')
  }

  pub fn is_valid_authority(s: &str) -> bool {
    let port = match s.strip_prefix('[') {
      // IP-literal: a real IPv6address or IPvFuture (RFC 3986 §3.2.2) — a
      // byte filter is not enough (`[127.0.0.1]` and `[::::]` are not
      // addresses; `[v1.a]` is).
      Some(rest) => {
        let Some((lit, after)) = rest.split_once(']') else {
          return false;
        };
        if !is_valid_ipv6(lit) && !is_valid_ipvfuture(lit) {
          return false;
        }
        if after.is_empty() {
          return true;
        }
        let Some(port) = after.strip_prefix(':') else {
          return false;
        };
        port
      }
      // reg-name [":" port] — a reg-name carries no `:`, so the LAST colon
      // starts the port and any earlier colon fails the byte check below.
      None => {
        let (host, port) = match s.rsplit_once(':') {
          Some((host, port)) => (host, port),
          None => (s, ""),
        };
        if host.is_empty() {
          return false;
        }
        let mut pending_hex: u8 = 0;
        for b in host.bytes() {
          if pending_hex > 0 {
            if !b.is_ascii_hexdigit() {
              return false;
            }
            pending_hex = pending_hex.saturating_sub(1);
            continue;
          }
          match b {
            b'%' => pending_hex = 2,
            _ if is_reg_name_byte(b) => {}
            _ => return false,
          }
        }
        if pending_hex > 0 {
          return false;
        }
        port
      }
    };
    // `port = *DIGIT` — empty is grammatically legal ("example.com:").
    port.bytes().all(|b| b.is_ascii_digit())
  }

  fn is_valid_ipv6(s: &str) -> bool {
    let (head, tail, compressed) = match s.split_once("::") {
      Some((head, tail)) => {
        if tail.contains("::") {
          return false; // a second `::`
        }
        (head, tail, true)
      }
      None => (s, "", false),
    };
    // Counts the h16 groups in one side; a trailing dotted-quad counts as 2.
    let count_groups = |part: &str, v4_may_end: bool| -> Option<usize> {
      if part.is_empty() {
        return Some(0);
      }
      let mut n = 0usize;
      let mut groups = part.split(':').peekable();
      while let Some(group) = groups.next() {
        let last = groups.peek().is_none();
        if group.is_empty() {
          return None; // `:` at an edge, or `:::`
        }
        if last && v4_may_end && group.contains('.') {
          if !is_valid_ipv4(group) {
            return None;
          }
          n = n.saturating_add(2);
        } else {
          if group.len() > 4 || !group.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
          }
          n = n.saturating_add(1);
        }
      }
      Some(n)
    };
    // Without compression the dotted-quad (if any) ends the whole address —
    // i.e. it sits at the end of `head`; with compression it ends `tail`.
    let Some(head_groups) = count_groups(head, !compressed) else {
      return false;
    };
    let Some(tail_groups) = count_groups(tail, true) else {
      return false;
    };
    let total = head_groups.saturating_add(tail_groups);
    if compressed {
      total <= 7 // `::` expands to at least one more group
    } else {
      total == 8
    }
  }

  fn is_valid_ipv4(s: &str) -> bool {
    let mut octets = 0usize;
    for octet in s.split('.') {
      octets = octets.saturating_add(1);
      if octet.is_empty()
        || octet.len() > 3
        || !octet.bytes().all(|b| b.is_ascii_digit())
        || (octet.len() > 1 && octet.starts_with('0'))
      {
        return false;
      }
      match octet.parse::<u16>() {
        Ok(v) if v <= 255 => {}
        _ => return false,
      }
    }
    octets == 4
  }

  fn is_valid_ipvfuture(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(['v', 'V']) else {
      return false;
    };
    let Some((version, tail)) = rest.split_once('.') else {
      return false;
    };
    !version.is_empty()
      && version.bytes().all(|b| b.is_ascii_hexdigit())
      && !tail.is_empty()
      && tail.bytes().all(|b| is_reg_name_byte(b) || b == b':')
  }

  fn valid_pq_bytes(bytes: impl Iterator<Item = u8>, mut in_query: bool) -> bool {
    let mut pending_hex: u8 = 0;
    for b in bytes {
      if pending_hex > 0 {
        if !b.is_ascii_hexdigit() {
          return false;
        }
        pending_hex = pending_hex.saturating_sub(1);
        continue;
      }
      match b {
        b'%' => pending_hex = 2,
        b'?' if !in_query => in_query = true,
        b'?' => {} // additional `?` is legal query data (RFC 3986 §3.4)
        _ if is_path_byte(b) => {}
        _ => return false,
      }
    }
    pending_hex == 0
  }

  pub(super) fn check_ipv6(s: &str) -> bool {
    is_valid_ipv6(s)
  }

  pub(super) fn check_ipv4(s: &str) -> bool {
    is_valid_ipv4(s)
  }

  pub(super) fn check_ipvfuture(s: &str) -> bool {
    is_valid_ipvfuture(s)
  }
}

/// Independent RFC 3986 Appendix B five-way split and ABNF component checks (F2 item 3).
mod oracle {
  use super::legacy;
  use uri_proto::{Authority, Host, Uri, UriRef};

  #[derive(Debug, Copy, Clone, Eq, PartialEq)]
  enum OracleHost<'a> {
    RegName(&'a str),
    Ipv4(&'a str),
    Ipv6(&'a str),
    IpvFuture(&'a str),
  }

  #[derive(Debug, Copy, Clone, Eq, PartialEq)]
  struct OracleAuthority<'a> {
    userinfo: Option<&'a str>,
    host: OracleHost<'a>,
    host_str: &'a str,
    port_str: Option<&'a str>,
  }

  #[derive(Debug, Copy, Clone, Eq, PartialEq)]
  struct OracleUri<'a> {
    scheme: Option<&'a str>,
    authority_raw: Option<&'a str>,
    authority: Option<OracleAuthority<'a>>,
    path: &'a str,
    query: Option<&'a str>,
    fragment: Option<&'a str>,
  }

  fn is_unreserved(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~')
  }

  fn is_sub_delims(b: u8) -> bool {
    matches!(
      b,
      b'!' | b'$' | b'&' | b'\'' | b'(' | b')' | b'*' | b'+' | b',' | b';' | b'='
    )
  }

  fn check_pct_set(s: &str, allowed: fn(u8) -> bool) -> bool {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
      let b = bytes[i];
      if allowed(b) {
        i += 1;
      } else if b == b'%' {
        if i + 2 >= bytes.len()
          || !bytes[i + 1].is_ascii_hexdigit()
          || !bytes[i + 2].is_ascii_hexdigit()
        {
          return false;
        }
        i += 3;
      } else {
        return false;
      }
    }
    true
  }

  fn is_reg_name(b: u8) -> bool {
    is_unreserved(b) || is_sub_delims(b)
  }

  fn is_userinfo(b: u8) -> bool {
    is_reg_name(b) || b == b':'
  }

  fn is_seg_nc(b: u8) -> bool {
    is_reg_name(b) || b == b'@'
  }

  fn is_path(b: u8) -> bool {
    is_reg_name(b) || b == b':' || b == b'@' || b == b'/'
  }

  fn is_query(b: u8) -> bool {
    is_path(b) || b == b'?'
  }

  fn is_valid_scheme(s: &str) -> bool {
    let mut bytes = s.bytes();
    let Some(first) = bytes.next() else {
      return false;
    };
    first.is_ascii_alphabetic()
      && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
  }

  /// Exact equivalent of RFC 3986 Appendix B's regex:
  /// `^(([^:/?#]+):)?(//([^/?#]*))?([^?#]*)(\?([^#]*))?(#(.*))?$`
  fn five_way_split(s: &str) -> (Option<&str>, Option<&str>, &str, Option<&str>, Option<&str>) {
    let bytes = s.as_bytes();
    let mut i = 0usize;
    let mut scheme = None;
    let mut j = 0usize;
    while j < bytes.len() && !matches!(bytes[j], b':' | b'/' | b'?' | b'#') {
      j += 1;
    }
    if j > 0 && j < bytes.len() && bytes[j] == b':' {
      scheme = Some(&s[..j]);
      i = j + 1;
    }

    let mut authority = None;
    if s[i..].starts_with("//") {
      i += 2;
      let k = s[i..].find(['/', '?', '#']).map_or(s.len(), |off| i + off);
      authority = Some(&s[i..k]);
      i = k;
    }

    let path_end = s[i..].find(['?', '#']).map_or(s.len(), |off| i + off);
    let path = &s[i..path_end];
    i = path_end;

    let mut query = None;
    if s[i..].starts_with('?') {
      i += 1;
      let q_end = s[i..].find('#').map_or(s.len(), |off| i + off);
      query = Some(&s[i..q_end]);
      i = q_end;
    }

    let mut fragment = None;
    if s[i..].starts_with('#') {
      fragment = Some(&s[i + 1..]);
    }

    (scheme, authority, path, query, fragment)
  }

  fn split_no_scheme(s: &str) -> (Option<&str>, &str, Option<&str>, Option<&str>) {
    let mut i = 0usize;
    let mut authority = None;
    if s.starts_with("//") {
      i = 2;
      let k = s[i..].find(['/', '?', '#']).map_or(s.len(), |off| i + off);
      authority = Some(&s[i..k]);
      i = k;
    }
    let path_end = s[i..].find(['?', '#']).map_or(s.len(), |off| i + off);
    let path = &s[i..path_end];
    i = path_end;
    let mut query = None;
    if s[i..].starts_with('?') {
      i += 1;
      let q_end = s[i..].find('#').map_or(s.len(), |off| i + off);
      query = Some(&s[i..q_end]);
      i = q_end;
    }
    let fragment = s[i..].strip_prefix('#');
    (authority, path, query, fragment)
  }

  fn parse_oracle_authority(auth: &str) -> Option<OracleAuthority<'_>> {
    let (userinfo, hostport) = match auth.split_once('@') {
      Some((u, hp)) => {
        if !check_pct_set(u, is_userinfo) {
          return None;
        }
        (Some(u), hp)
      }
      None => (None, auth),
    };
    if let Some(rest) = hostport.strip_prefix('[') {
      let (lit, after) = rest.split_once(']')?;
      let host = if legacy::check_ipv6(lit) {
        OracleHost::Ipv6(lit)
      } else if legacy::check_ipvfuture(lit) {
        OracleHost::IpvFuture(lit)
      } else {
        return None;
      };
      let port_str = if after.is_empty() {
        None
      } else {
        let p = after.strip_prefix(':')?;
        if !p.bytes().all(|b| b.is_ascii_digit()) {
          return None;
        }
        Some(p)
      };
      let host_str = &hostport[..1 + lit.len() + 1];
      Some(OracleAuthority {
        userinfo,
        host,
        host_str,
        port_str,
      })
    } else {
      let (host_str, port_str) = match hostport.split_once(':') {
        Some((h, p)) => {
          if !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
          }
          (h, Some(p))
        }
        None => (hostport, None),
      };
      if !check_pct_set(host_str, is_reg_name) {
        return None;
      }
      let host = if legacy::check_ipv4(host_str) {
        OracleHost::Ipv4(host_str)
      } else {
        OracleHost::RegName(host_str)
      };
      Some(OracleAuthority {
        userinfo,
        host,
        host_str,
        port_str,
      })
    }
  }

  fn parse_oracle_uri(s: &str, require_scheme: bool) -> Option<OracleUri<'_>> {
    let (mut scheme, mut authority_raw, mut path, mut query, mut fragment) = five_way_split(s);

    if let Some(sch) = scheme {
      if !is_valid_scheme(sch) {
        if require_scheme {
          return None;
        }
        scheme = None;
        (authority_raw, path, query, fragment) = split_no_scheme(s);
      }
    } else if require_scheme {
      return None;
    }

    let authority = match authority_raw {
      Some(raw) => Some(parse_oracle_authority(raw)?),
      None => None,
    };

    if authority.is_none() && scheme.is_none() && !path.is_empty() && !path.starts_with('/') {
      // RFC 3986 §4.2 relative-path first segment cannot contain ':'.
      let first_seg = path.split('/').next().unwrap_or("");
      if !check_pct_set(first_seg, is_seg_nc) {
        return None;
      }
    }
    if !check_pct_set(path, is_path) {
      return None;
    }
    if let Some(q) = query
      && !check_pct_set(q, is_query)
    {
      return None;
    }
    if let Some(f) = fragment
      && !check_pct_set(f, is_query)
    {
      return None;
    }

    Some(OracleUri {
      scheme,
      authority_raw,
      authority,
      path,
      query,
      fragment,
    })
  }

  fn host_matches(got: Host<'_>, want: OracleHost<'_>) -> bool {
    match (got, want) {
      (Host::RegName(a), OracleHost::RegName(b))
      | (Host::Ipv4(a), OracleHost::Ipv4(b))
      | (Host::Ipv6(a), OracleHost::Ipv6(b))
      | (Host::IpvFuture(a), OracleHost::IpvFuture(b)) => a == b,
      _ => false,
    }
  }

  fn authority_matches(got: Authority<'_>, want: OracleAuthority<'_>) -> bool {
    got.userinfo() == want.userinfo
      && host_matches(got.host(), want.host)
      && got.host_str() == want.host_str
      && got.port_str() == want.port_str
  }

  pub(super) fn check_oracle_all_three(corpus: &str, idx: usize, s: &str) {
    // 1. Uri::parse
    let got_uri = Uri::parse(s);
    let want_uri = parse_oracle_uri(s, true);
    match (got_uri, want_uri) {
      (Ok(u), Some(w)) => {
        let auth_ok = match (u.authority(), w.authority, w.authority_raw) {
          (Some(a), Some(wa), Some(raw)) => a.as_str() == raw && authority_matches(a, wa),
          (None, None, None) => true,
          _ => false,
        };
        assert!(
          Some(u.scheme()) == w.scheme
            && auth_ok
            && u.path() == w.path
            && u.query() == w.query
            && u.fragment() == w.fragment,
          "{corpus} Uri::parse slice mismatch at #{idx} ({s:?}): got ({:?}, {:?}, {:?}, {:?}, {:?}), oracle {w:?}",
          u.scheme(),
          u.authority().map(|a| a.as_str()),
          u.path(),
          u.query(),
          u.fragment()
        );
      }
      (Err(_), None) => {}
      (got, want) => panic!(
        "{corpus} Uri::parse verdict mismatch at #{idx} ({s:?}): uri-proto={got:?}, oracle={want:?}"
      ),
    }

    // 2. UriRef::parse
    let got_ref = UriRef::parse(s);
    let want_ref = parse_oracle_uri(s, false);
    match (got_ref, want_ref) {
      (Ok(ur), Some(w)) => {
        let auth_ok = match (ur.authority(), w.authority, w.authority_raw) {
          (Some(a), Some(wa), Some(raw)) => a.as_str() == raw && authority_matches(a, wa),
          (None, None, None) => true,
          _ => false,
        };
        assert!(
          ur.scheme() == w.scheme
            && ur.is_relative() == w.scheme.is_none()
            && auth_ok
            && ur.path() == w.path
            && ur.query() == w.query
            && ur.fragment() == w.fragment,
          "{corpus} UriRef::parse slice mismatch at #{idx} ({s:?})"
        );
      }
      (Err(_), None) => {}
      (got, want) => panic!(
        "{corpus} UriRef::parse verdict mismatch at #{idx} ({s:?}): uri-proto={got:?}, oracle={want:?}"
      ),
    }

    // 3. Authority::parse
    let got_auth = Authority::parse(s);
    let want_auth = parse_oracle_authority(s);
    match (got_auth, want_auth) {
      (Ok(a), Some(wa)) => {
        assert!(
          a.as_str() == s && authority_matches(a, wa),
          "{corpus} Authority::parse slice mismatch at #{idx} ({s:?})"
        );
      }
      (Err(_), None) => {}
      (got, want) => panic!(
        "{corpus} Authority::parse verdict mismatch at #{idx} ({s:?}): uri-proto={got:?}, oracle={want:?}"
      ),
    }
  }
}

fn for_each_over_alphabet(alphabet: &[u8], max_len: usize, mut f: impl FnMut(usize, &str)) {
  let mut idx = 0usize;
  let mut buf = String::with_capacity(max_len);

  fn rec(
    alphabet: &[u8],
    target_len: usize,
    buf: &mut String,
    idx: &mut usize,
    f: &mut impl FnMut(usize, &str),
  ) {
    if buf.len() == target_len {
      f(*idx, buf.as_str());
      *idx += 1;
      return;
    }
    for &b in alphabet {
      buf.push(char::from(b));
      rec(alphabet, target_len, buf, idx, f);
      buf.pop();
    }
  }

  for len in 0..=max_len {
    rec(alphabet, len, &mut buf, &mut idx, &mut f);
  }
}

fn generate_tokens(max_pieces: usize, max_rep: usize) -> BTreeSet<String> {
  const PIECES: &[&str] = &[
    "",
    "0",
    "1",
    "ffff",
    "FfFf",
    "12345",
    "g",
    "1.2.3.4",
    "255.255.255.255",
    "256.1.1.1",
    "01.1.1.1",
    "0.0.0.0",
    "1.2.3",
    "1.2.3.4.5",
  ];
  const TAILS: &[Option<&str>] = &[
    None,
    Some("1.2.3.4"),
    Some("255.255.255.255"),
    Some("256.1.1.1"),
    Some("01.1.1.1"),
    Some("1.2.3"),
  ];

  let mut out = BTreeSet::new();

  fn add_piece_combos(
    pieces: &[&str],
    cur: &mut String,
    depth: usize,
    target: usize,
    out: &mut BTreeSet<String>,
  ) {
    if depth == target {
      out.insert(cur.clone());
      out.insert(format!("::{cur}"));
      out.insert(format!("{cur}::"));
      return;
    }
    let saved = cur.len();
    for sep in [":", "::"] {
      for &p in pieces {
        cur.push_str(sep);
        cur.push_str(p);
        add_piece_combos(pieces, cur, depth + 1, target, out);
        cur.truncate(saved);
      }
    }
  }

  let mut cur = String::new();
  for k in 1..=max_pieces {
    for &p in PIECES {
      cur.clear();
      cur.push_str(p);
      add_piece_combos(PIECES, &mut cur, 1, k, &mut out);
    }
  }

  let join_ones = |count: usize, tail: Option<&str>| -> String {
    let mut s = String::new();
    for i in 0..count {
      if i > 0 {
        s.push(':');
      }
      s.push('1');
    }
    if let Some(t) = tail {
      if count > 0 {
        s.push(':');
      }
      s.push_str(t);
    }
    s
  };

  for before in 0..=max_rep {
    for after in 0..=max_rep {
      for &tail in TAILS {
        let lhs = join_ones(before, None);
        let rhs = join_ones(after, tail);
        out.insert(format!("{lhs}::{rhs}"));
        out.insert(join_ones(before + after, tail));
      }
    }
  }
  out
}

fn check_ipv6_candidate(
  corpus: &str,
  idx: usize,
  s: &str,
  uri_buf: &mut String,
  hp_buf: &mut String,
) {
  uri_buf.clear();
  uri_buf.push_str("http://[");
  uri_buf.push_str(s);
  uri_buf.push_str("]/");

  let want_v6 = legacy::check_ipv6(s);
  let want_vfut = legacy::check_ipvfuture(s);
  let want_lit = want_v6 || want_vfut;

  let res = Uri::parse(uri_buf);
  match (&res, want_lit) {
    (Ok(u), true) => {
      let host = u.authority().expect("has authority").host();
      let is_v6 = matches!(host, Host::Ipv6(_));
      assert_eq!(
        is_v6, want_v6,
        "{corpus} Uri::parse host-kind mismatch at #{idx} ({s:?}): got {host:?}, legacy v6={want_v6}"
      );
    }
    (Err(_), false) => {}
    _ => {
      panic!("{corpus} Uri::parse mismatch at #{idx} ({s:?}): uri-proto={res:?}, legacy={want_lit}")
    }
  }

  // F2 item 1: host_port("[s]") and host_port("[s]:80") vs legacy::is_valid_authority.
  hp_buf.clear();
  hp_buf.push('[');
  hp_buf.push_str(s);
  hp_buf.push(']');
  let got_hp = validate::host_port(hp_buf);
  let want_hp = legacy::is_valid_authority(hp_buf);
  assert_eq!(
    got_hp.is_ok(),
    want_hp,
    "{corpus} host_port([s]) mismatch at #{idx} ({hp_buf:?}): uri-proto={got_hp:?}, legacy={want_hp}"
  );

  hp_buf.push_str(":80");
  let got_hp80 = validate::host_port(hp_buf);
  let want_hp80 = legacy::is_valid_authority(hp_buf);
  assert_eq!(
    got_hp80.is_ok(),
    want_hp80,
    "{corpus} host_port([s]:80) mismatch at #{idx} ({hp_buf:?}): uri-proto={got_hp80:?}, legacy={want_hp80}"
  );
}

#[test]
fn ipv6_small_and_host_port_differential() {
  let (alpha_len, max_rep) = if cfg!(miri) { (3, 3) } else { (5, 9) };
  let mut set = generate_tokens(2, max_rep);
  for_each_over_alphabet(b"0f:.1]", alpha_len, |_, s| {
    set.insert(s.to_string());
  });
  for_each_over_alphabet(b"01:.25", alpha_len, |_, s| {
    set.insert(s.to_string());
  });
  if !cfg!(miri) {
    assert_eq!(set.len(), 19_103);
  }
  let mut uri_buf = String::new();
  let mut hp_buf = String::new();
  for (idx, s) in set.iter().enumerate() {
    check_ipv6_candidate("ipv6_small", idx, s, &mut uri_buf, &mut hp_buf);
  }
}

#[test]
fn validator_byte_sweep_f1_f2() {
  const HP_19: &[&str] = &[
    "{}",
    "a{}",
    "{}a",
    "a{}b",
    "a:{}",
    "a:8{}",
    "[{}]",
    "[::{}]",
    "[::1{}]",
    "[v{}.a]",
    "[v1{}a]",
    "[v1.{}]",
    "[v1.a{}]",
    "[::1]{}",
    "[::1]:{}",
    "[::1]:8{}",
    "[v1.a]:{}",
    "a%4{}",
    "a%{}1",
  ];
  const HP_5: &[&str] = &[
    "[v1.%{}{}]",
    "[::1]:%{}{}",
    "a:%{}{}",
    "a%{}{}",
    "[::%{}{}]",
  ];
  const OF_11: &[&str] = &[
    "{}", "/{}", "/a{}", "/a{}b", "/a/{}", "/?{}", "/a?b{}", "/a?{}b", "/%4{}", "/?%4{}", "{}/a",
  ];
  const Q_6: &[&str] = &["{}", "a{}", "a{}b", "?{}", "%4{}", "a=b&c{}"];
  const HEX_SWEEP: &[u8] = b"0123456789abcdefABCDEFgG%";

  let mut one_bytes: Vec<char> = (0u8..=0x7F).map(char::from).collect();
  one_bytes.push('\u{00E9}');

  fn expand_one(buf: &mut String, tpl: &str, c: char) {
    buf.clear();
    let (head, tail) = tpl.split_once("{}").expect("template placeholder");
    buf.push_str(head);
    buf.push(c);
    buf.push_str(tail);
  }

  let mut buf = String::new();
  let mut total = 0usize;

  for &tpl in HP_19 {
    for &c in &one_bytes {
      expand_one(&mut buf, tpl, c);
      let got = validate::host_port(&buf);
      let want = legacy::is_valid_authority(&buf);
      assert_eq!(
        got.is_ok(),
        want,
        "sweep host_port(19) mismatch at #{total} ({buf:?}): uri-proto={got:?}, legacy={want}"
      );
      total += 1;
    }
  }

  for &tpl in HP_5 {
    let (head, rest) = tpl.split_once("{}").expect("first placeholder");
    let (mid, tail) = rest.split_once("{}").expect("second placeholder");
    for &b1 in HEX_SWEEP {
      for &b2 in HEX_SWEEP {
        buf.clear();
        buf.push_str(head);
        buf.push(char::from(b1));
        buf.push_str(mid);
        buf.push(char::from(b2));
        buf.push_str(tail);
        let got = validate::host_port(&buf);
        let want = legacy::is_valid_authority(&buf);
        assert_eq!(
          got.is_ok(),
          want,
          "sweep host_port(5) mismatch at #{total} ({buf:?}): uri-proto={got:?}, legacy={want}"
        );
        total += 1;
      }
    }
  }

  for &tpl in OF_11 {
    for &c in &one_bytes {
      expand_one(&mut buf, tpl, c);
      let got = validate::origin_form(&buf);
      let want = legacy::is_valid_path_and_query(&buf);
      assert_eq!(
        got.is_ok(),
        want,
        "sweep origin_form mismatch at #{total} ({buf:?}): uri-proto={got:?}, legacy={want}"
      );
      total += 1;
    }
  }

  for &tpl in Q_6 {
    for &c in &one_bytes {
      expand_one(&mut buf, tpl, c);
      let got = validate::query(&buf);
      let want = legacy::is_valid_query(&buf);
      assert_eq!(
        got.is_ok(),
        want,
        "sweep query mismatch at #{total} ({buf:?}): uri-proto={got:?}, legacy={want}"
      );
      total += 1;
    }
  }

  assert_eq!(total, 7_769);
}

#[test]
fn validator_small_differential() {
  let max_len = if cfg!(miri) { 3 } else { 4 };
  for_each_over_alphabet(b"a1:[]@%.v/", max_len, |idx, s| {
    let got = validate::host_port(s);
    let want = legacy::is_valid_authority(s);
    assert_eq!(
      got.is_ok(),
      want,
      "host_port small mismatch at #{idx} ({s:?}): uri-proto={got:?}, legacy={want}"
    );
  });
  for_each_over_alphabet(b"/a?%1#: ", max_len, |idx, s| {
    let got = validate::origin_form(s);
    let want = legacy::is_valid_path_and_query(s);
    assert_eq!(
      got.is_ok(),
      want,
      "origin_form small mismatch at #{idx} ({s:?}): uri-proto={got:?}, legacy={want}"
    );
  });
  for_each_over_alphabet(b"a?%1#/ [", max_len, |idx, s| {
    let got = validate::query(s);
    let want = legacy::is_valid_query(s);
    assert_eq!(
      got.is_ok(),
      want,
      "query small mismatch at #{idx} ({s:?}): uri-proto={got:?}, legacy={want}"
    );
  });
}

#[test]
fn oracle_small_differential() {
  for_each_over_alphabet(b"a1:/?#@%[].", 3, |idx, s| {
    oracle::check_oracle_all_three("oracle_small", idx, s);
  });
}

#[test]
#[ignore = "large corpus: run by the uri-corpus CI job"]
fn large_ipv6_corpus_and_host_port() {
  let mut uri_buf = String::new();
  let mut hp_buf = String::new();
  let mut count = 0usize;

  for_each_over_alphabet(b"0f:.1]", 8, |idx, s| {
    check_ipv6_candidate("ipv6_0f_len8", idx, s, &mut uri_buf, &mut hp_buf);
    count += 1;
  });
  for_each_over_alphabet(b"01:.25", 9, |idx, s| {
    check_ipv6_candidate("ipv6_01_len9", idx, s, &mut uri_buf, &mut hp_buf);
    count += 1;
  });
  let tokens = generate_tokens(3, 9);
  assert_eq!(tokens.len(), 32_421);
  for (idx, s) in tokens.iter().enumerate() {
    check_ipv6_candidate("ipv6_tokens", idx, s, &mut uri_buf, &mut hp_buf);
    count += 1;
  }
  assert_eq!(count, 14_141_195);
}

#[test]
#[ignore = "large corpus: run by the uri-corpus CI job"]
fn large_validators_corpus() {
  let mut count = 0usize;
  for_each_over_alphabet(b"a1:[]@%.v/", 6, |idx, s| {
    let got = validate::host_port(s);
    let want = legacy::is_valid_authority(s);
    assert_eq!(
      got.is_ok(),
      want,
      "host_port large mismatch at #{idx} ({s:?}): uri-proto={got:?}, legacy={want}"
    );
    count += 1;
  });
  for_each_over_alphabet(b"/a?%1#: ", 6, |idx, s| {
    let got = validate::origin_form(s);
    let want = legacy::is_valid_path_and_query(s);
    assert_eq!(
      got.is_ok(),
      want,
      "origin_form large mismatch at #{idx} ({s:?}): uri-proto={got:?}, legacy={want}"
    );
    count += 1;
  });
  for_each_over_alphabet(b"a?%1#/ [", 6, |idx, s| {
    let got = validate::query(s);
    let want = legacy::is_valid_query(s);
    assert_eq!(
      got.is_ok(),
      want,
      "query large mismatch at #{idx} ({s:?}): uri-proto={got:?}, legacy={want}"
    );
    count += 1;
  });
  assert_eq!(count, 1_710_297);
}

#[test]
#[ignore = "large corpus: run by the uri-corpus CI job"]
fn large_oracle_corpus() {
  let mut count = 0usize;
  for_each_over_alphabet(b"a1:/?#@%[].", 6, |idx, s| {
    oracle::check_oracle_all_three("oracle_large", idx, s);
    count += 1;
  });
  assert_eq!(count, 1_948_717);
}

fn rfc_remove_dot_segments(path: &str) -> String {
  let mut inp = String::from(path);
  let mut out = String::new();
  while !inp.is_empty() {
    if let Some(rest) = inp.strip_prefix("../") {
      inp = String::from(rest);
    } else if let Some(rest) = inp.strip_prefix("./") {
      inp = String::from(rest);
    } else if let Some(rest) = inp.strip_prefix("/./") {
      inp = format!("/{rest}");
    } else if inp == "/." {
      inp = String::from("/");
    } else if let Some(rest) = inp.strip_prefix("/../") {
      inp = format!("/{rest}");
      match out.rfind('/') {
        Some(k) => out.truncate(k),
        None => out.clear(),
      }
    } else if inp == "/.." {
      inp = String::from("/");
      match out.rfind('/') {
        Some(k) => out.truncate(k),
        None => out.clear(),
      }
    } else if inp == "." || inp == ".." {
      inp.clear();
    } else {
      let start = usize::from(inp.starts_with('/'));
      let k = inp[start..].find('/').map_or(inp.len(), |off| start + off);
      out.push_str(&inp[..k]);
      inp.drain(..k);
    }
  }
  out
}

fn rfc_merge(base_has_auth: bool, base_path: &str, r_path: &str) -> String {
  if base_has_auth && base_path.is_empty() {
    format!("/{r_path}")
  } else if let Some(k) = base_path.rfind('/') {
    format!("{}{r_path}", &base_path[..=k])
  } else {
    String::from(r_path)
  }
}

fn model_resolve(base: Uri<'_>, r: UriRef<'_>) -> Result<String, ResolveError> {
  let b_auth = base.authority().map(|a| a.as_str());
  let (t_scheme, t_auth, t_path, t_query) = if let Some(rs) = r.scheme() {
    (
      rs,
      r.authority().map(|a| a.as_str()),
      rfc_remove_dot_segments(r.path()),
      r.query(),
    )
  } else if let Some(ra) = r.authority() {
    (
      base.scheme(),
      Some(ra.as_str()),
      rfc_remove_dot_segments(r.path()),
      r.query(),
    )
  } else {
    let rp = r.path();
    let (tp, tq) = if rp.is_empty() {
      (
        String::from(base.path()),
        r.query().or_else(|| base.query()),
      )
    } else if rp.starts_with('/') {
      (rfc_remove_dot_segments(rp), r.query())
    } else {
      let merged = rfc_merge(b_auth.is_some(), base.path(), rp);
      (rfc_remove_dot_segments(&merged), r.query())
    };
    (base.scheme(), b_auth, tp, tq)
  };
  let t_frag = r.fragment();

  if t_auth.is_none() && t_path.starts_with("//") {
    return Err(ResolveError::AuthoritylessDoubleSlash);
  }

  let mut out = String::new();
  out.push_str(t_scheme);
  out.push(':');
  if let Some(a) = t_auth {
    out.push_str("//");
    out.push_str(a);
  }
  out.push_str(&t_path);
  if let Some(q) = t_query {
    out.push('?');
    out.push_str(q);
  }
  if let Some(f) = t_frag {
    out.push('#');
    out.push_str(f);
  }
  Ok(out)
}

fn check_resolved_invariants(resolved: Uri<'_>) {
  let reparsed = Uri::parse(resolved.as_str())
    .unwrap_or_else(|e| panic!("resolved {:?} failed re-parse: {e}", resolved.as_str()));
  assert_eq!(resolved.scheme(), reparsed.scheme());
  match (resolved.authority(), reparsed.authority()) {
    (Some(got), Some(want)) => {
      assert_eq!(got.as_str(), want.as_str());
      assert_eq!(got.userinfo(), want.userinfo());
      assert_eq!(got.host_str(), want.host_str());
      match (got.host(), want.host()) {
        (Host::RegName(a), Host::RegName(b))
        | (Host::Ipv4(a), Host::Ipv4(b))
        | (Host::Ipv6(a), Host::Ipv6(b))
        | (Host::IpvFuture(a), Host::IpvFuture(b)) => assert_eq!(a, b),
        (a, b) => panic!(
          "host variant mismatch on {:?}: {a:?} vs {b:?}",
          resolved.as_str()
        ),
      }
      assert_eq!(got.port_str(), want.port_str());
      assert_eq!(got.port(), want.port());
    }
    (None, None) => {}
    (a, b) => panic!(
      "authority presence mismatch on {:?}: {a:?} vs {b:?}",
      resolved.as_str()
    ),
  }
  assert_eq!(resolved.path(), reparsed.path());
  assert_eq!(resolved.query(), reparsed.query());
  assert_eq!(resolved.fragment(), reparsed.fragment());
}

fn check_resolve_pair(
  corpus: &str,
  base: Uri<'_>,
  ref_: UriRef<'_>,
  buf: &mut Vec<u8>,
  short: &mut Vec<u8>,
) {
  let want = model_resolve(base, ref_);
  let max_len = base.resolved_max_len(ref_);

  for fill in [0x00u8, b'/'] {
    buf.clear();
    buf.resize(max_len, fill);
    let got = base.resolve_into(ref_, buf.as_mut_slice());
    match (got, &want) {
      (Ok(u), Ok(want_str)) => {
        assert_eq!(
          u.as_str(),
          want_str.as_str(),
          "{corpus}: {:?} + {:?} (fill={fill:#04x})",
          base.as_str(),
          ref_.as_str()
        );
        assert!(u.as_str().len() <= max_len);
        check_resolved_invariants(u);
      }
      (Err(e), Err(want_err)) => {
        assert_eq!(
          e,
          *want_err,
          "{corpus}: {:?} + {:?} (fill={fill:#04x})",
          base.as_str(),
          ref_.as_str()
        );
        assert!(
          buf.iter().all(|&b| b == fill),
          "{corpus}: {:?} + {:?}: out touched on error",
          base.as_str(),
          ref_.as_str()
        );
      }
      (left, right) => panic!(
        "{corpus}: {:?} + {:?}: got {left:?}, want {right:?}",
        base.as_str(),
        ref_.as_str()
      ),
    }
  }

  match want {
    Ok(_) if max_len > 0 => {
      short.clear();
      short.resize(max_len - 1, 0x5A);
      let err = base.resolve_into(ref_, short.as_mut_slice()).unwrap_err();
      assert_eq!(
        err,
        ResolveError::BufferTooSmall(BufferTooSmall {
          need: max_len,
          have: max_len - 1,
        }),
        "{corpus}: {:?} + {:?}",
        base.as_str(),
        ref_.as_str()
      );
      assert!(short.iter().all(|&b| b == 0x5A));
    }
    Err(want_err) => {
      let empty_err = base.resolve_into(ref_, &mut []).unwrap_err();
      assert_eq!(empty_err, want_err);
    }
    Ok(_) => {}
  }
}

fn collect_part1_bases(max_path_len: usize) -> Vec<String> {
  let mut bases = Vec::new();
  for au in [None, Some("h")] {
    for_each_over_alphabet(b"a./", max_path_len, |_, p| {
      let s = match au {
        Some(a) => format!("s://{a}{p}"),
        None => format!("s:{p}"),
      };
      if let Ok(u) = Uri::parse(&s)
        && u.authority().map(|a| a.as_str()) == au
        && u.path() == p
      {
        bases.push(s);
      }
    });
  }
  bases
}

fn collect_part1_refs(max_path_len: usize) -> Vec<String> {
  let mut refs = Vec::new();
  for_each_over_alphabet(b"a./", max_path_len, |_, p| {
    if UriRef::parse(p).is_ok() {
      refs.push(p.to_string());
    }
  });
  refs
}

fn recompose_5(
  scheme: Option<&str>,
  authority: Option<&str>,
  path: &str,
  query: Option<&str>,
  fragment: Option<&str>,
) -> String {
  let mut out = String::new();
  if let Some(s) = scheme {
    out.push_str(s);
    out.push(':');
  }
  if let Some(a) = authority {
    out.push_str("//");
    out.push_str(a);
  }
  out.push_str(path);
  if let Some(q) = query {
    out.push('?');
    out.push_str(q);
  }
  if let Some(f) = fragment {
    out.push('#');
    out.push_str(f);
  }
  out
}

fn collect_part2_bases(
  auths: &[Option<&str>],
  paths: &[&str],
  queries: &[Option<&str>],
  fragments: &[Option<&str>],
) -> Vec<String> {
  let mut bases = Vec::new();
  for &au in auths {
    for &p in paths {
      for &q in queries {
        for &f in fragments {
          let s = recompose_5(Some("s"), au, p, q, f);
          if let Ok(u) = Uri::parse(&s)
            && u.scheme() == "s"
            && u.authority().map(|a| a.as_str()) == au
            && u.path() == p
            && u.query() == q
            && u.fragment() == f
          {
            bases.push(s);
          }
        }
      }
    }
  }
  bases
}

fn collect_part2_refs(
  schemes: &[Option<&str>],
  auths: &[Option<&str>],
  paths: &[&str],
  queries: &[Option<&str>],
  fragments: &[Option<&str>],
) -> Vec<String> {
  let mut refs = Vec::new();
  for &sc in schemes {
    for &au in auths {
      for &p in paths {
        for &q in queries {
          for &f in fragments {
            let s = recompose_5(sc, au, p, q, f);
            if let Ok(ur) = UriRef::parse(&s)
              && ur.scheme() == sc
              && ur.authority().map(|a| a.as_str()) == au
              && ur.path() == p
              && ur.query() == q
              && ur.fragment() == f
            {
              refs.push(s);
            }
          }
        }
      }
    }
  }
  refs
}

const PART2_BASE_AUTHS: &[Option<&str>] = &[None, Some(""), Some("h"), Some("u@h:8")];
const PART2_BASE_PATHS: &[&str] = &[
  "", "/", "a", "/a", "a/b", "/a/b", "/a/b/", "/a/./b", "/a/../b", "a/..", ".", "/..", "/a//b",
  "a//b/",
];
const PART2_BASE_QUERIES: &[Option<&str>] = &[None, Some(""), Some("q"), Some("q/x")];
const PART2_BASE_FRAGMENTS: &[Option<&str>] = &[None, Some("f")];

const PART2_REF_SCHEMES: &[Option<&str>] = &[None, Some("s"), Some("t")];
const PART2_REF_AUTHS: &[Option<&str>] = &[None, Some(""), Some("g"), Some("v@g:9")];
const PART2_REF_PATHS: &[&str] = &[
  "",
  "/",
  "a",
  "/a",
  "a/b",
  ".",
  "..",
  "./",
  "../",
  "./a",
  "../a",
  "../../a",
  "/.",
  "/..",
  "/./a",
  "/../a",
  "a/.",
  "a/..",
  "a/./b",
  "a/../b",
  "/.//a",
  ".//a",
  ".///a",
  "..//a",
  "/a/..//b",
  "a/..//b",
  "//a",
  "/a//",
  "a//",
  "/.a",
  "/..a",
  "/a.",
  "/a..",
  "...",
  "/...",
  "a/...",
  "./.",
  "./..",
  "../.",
  "../..",
  "/a/b/../../..//c",
  "a:b",
  "./a:b",
];
const PART2_REF_QUERIES: &[Option<&str>] = &[None, Some(""), Some("y"), Some("y/../z")];
const PART2_REF_FRAGMENTS: &[Option<&str>] = &[None, Some(""), Some("z")];

#[test]
fn resolve_small_part1_differential() {
  let (base_len, ref_len) = if cfg!(miri) { (2, 3) } else { (3, 4) };
  let bases = collect_part1_bases(base_len);
  let refs = collect_part1_refs(ref_len);
  let mut buf = Vec::new();
  let mut short = Vec::new();
  for b_str in &bases {
    let base = Uri::parse(b_str).unwrap();
    for r_str in &refs {
      let ref_ = UriRef::parse(r_str).unwrap();
      check_resolve_pair("resolve_small_part1", base, ref_, &mut buf, &mut short);
    }
  }
}

#[test]
fn resolve_small_part2_differential() {
  let (b_auths, b_paths, b_queries, b_frags) = if cfg!(miri) {
    (
      &PART2_BASE_AUTHS[..2],
      &["", "/a/b", "a/..", "/a/.."][..],
      &PART2_BASE_QUERIES[..1],
      &PART2_BASE_FRAGMENTS[..1],
    )
  } else {
    (
      PART2_BASE_AUTHS,
      &["", "/", "a", "/a/b", "a/..", "/.."][..],
      &[None, Some("q/x")][..],
      PART2_BASE_FRAGMENTS,
    )
  };
  let (r_schemes, r_auths, r_paths, r_queries, r_frags) = if cfg!(miri) {
    (
      &[None, Some("t")][..],
      &PART2_REF_AUTHS[..2],
      &["", "/", ".", "..", "./a", "/.//a", ".///a", "a/..//b"][..],
      &PART2_REF_QUERIES[..1],
      &PART2_REF_FRAGMENTS[..1],
    )
  } else {
    (
      PART2_REF_SCHEMES,
      PART2_REF_AUTHS,
      &[
        "",
        "/",
        "a",
        ".",
        "..",
        "./a",
        "../a",
        "/.//a",
        ".//a",
        ".///a",
        "a/..//b",
        "/a/b/../../..//c",
        "./a:b",
      ][..],
      &[None, Some(""), Some("y/../z")][..],
      &[None, Some("z")][..],
    )
  };

  let bases = collect_part2_bases(b_auths, b_paths, b_queries, b_frags);
  let refs = collect_part2_refs(r_schemes, r_auths, r_paths, r_queries, r_frags);
  let mut buf = Vec::new();
  let mut short = Vec::new();
  for b_str in &bases {
    let base = Uri::parse(b_str).unwrap();
    for r_str in &refs {
      let ref_ = UriRef::parse(r_str).unwrap();
      check_resolve_pair("resolve_small_part2", base, ref_, &mut buf, &mut short);
    }
  }
}

#[test]
#[ignore = "large corpus: run by the uri-corpus CI job"]
fn large_resolution_corpus_part1() {
  let bases = collect_part1_bases(5);
  let refs = collect_part1_refs(7);
  assert_eq!(bases.len(), 446);
  assert_eq!(refs.len(), 3_280);
  let mut count = 0usize;
  let mut buf = Vec::new();
  let mut short = Vec::new();
  for b_str in &bases {
    let base = Uri::parse(b_str).unwrap();
    for r_str in &refs {
      let ref_ = UriRef::parse(r_str).unwrap();
      check_resolve_pair("resolve_large_part1", base, ref_, &mut buf, &mut short);
      count += 1;
    }
  }
  assert_eq!(count, 1_462_880);
}

#[test]
#[ignore = "large corpus: run by the uri-corpus CI job"]
fn large_resolution_corpus_part2() {
  let bases = collect_part2_bases(
    PART2_BASE_AUTHS,
    PART2_BASE_PATHS,
    PART2_BASE_QUERIES,
    PART2_BASE_FRAGMENTS,
  );
  let refs = collect_part2_refs(
    PART2_REF_SCHEMES,
    PART2_REF_AUTHS,
    PART2_REF_PATHS,
    PART2_REF_QUERIES,
    PART2_REF_FRAGMENTS,
  );
  assert_eq!(bases.len(), 328);
  assert_eq!(refs.len(), 3_336);
  let mut count = 0usize;
  let mut buf = Vec::new();
  let mut short = Vec::new();
  for b_str in &bases {
    let base = Uri::parse(b_str).unwrap();
    for r_str in &refs {
      let ref_ = UriRef::parse(r_str).unwrap();
      check_resolve_pair("resolve_large_part2", base, ref_, &mut buf, &mut short);
      count += 1;
    }
  }
  assert_eq!(count, 1_094_208);
}
