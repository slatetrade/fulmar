use super::*;

#[test]
fn versions_are_ordered() {
  let all = [Version::Http10, Version::Http11, Version::H2, Version::H3];
  assert!(all.is_sorted());
  assert_eq!(
    all.map(Version::as_str),
    ["HTTP/1.0", "HTTP/1.1", "HTTP/2", "HTTP/3"]
  );
  assert_eq!(Version::H2.to_string(), "HTTP/2");
}

#[test]
fn schemes_know_their_port() {
  let facts = |scheme: Scheme| (scheme.to_string(), scheme.default_port(), scheme.is_tls());
  assert_eq!(facts(Scheme::Http), ("http".into(), 80, false));
  assert_eq!(facts(Scheme::Https), ("https".into(), 443, true));
}
