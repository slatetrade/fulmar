//! The media surface is reachable from the crate root, and the pieces issue
//! #42 asked for compose without a caller re-reading any bytes. So are the
//! other `http-semantics` modules this crate re-exports, and the request-target
//! rules a router needs, for a caller that names this crate alone.

use h1_proto::{
  MediaType, Target, Weight, media_type, method, negotiation, target_uri,
  validate::parse_content_length, weight_for,
};

#[test]
fn a_graphql_over_http_server_can_discriminate_its_two_types() {
  let accept = b"application/graphql-response+json;q=0.9, application/json;q=0.5";
  let candidates = [
    b"application/graphql-response+json".as_slice(),
    b"application/json",
  ];
  let best = candidates
    .iter()
    .filter_map(|c| media_type(c).ok())
    .max_by_key(|m| weight_for(m, [accept.as_slice()]).unwrap_or(Weight::ZERO))
    .expect("one candidate parses");
  assert_eq!(best.subtype(), "graphql-response+json");
}

#[test]
fn content_length_is_reachable() {
  assert_eq!(parse_content_length(b"1024"), Ok(1024));
  assert!(parse_content_length(b"10 24").is_err());
}

#[test]
fn a_content_type_carries_its_charset() {
  let m: MediaType<'_> = media_type(b"text/html;charset=\"utf-8\"").expect("valid");
  let charset = m
    .params()
    .filter_map(Result::ok)
    .find(|(name, _)| name.eq_ignore_ascii_case(b"charset"))
    .map(|(_, value)| value)
    .expect("a charset");
  assert!(charset.eq_unescaped_ignore_ascii_case("UTF-8"));
}

// RFC 9110 §9.2: the method properties a client's retry decision turns on,
// reached through this crate.
#[test]
fn the_method_properties_are_reachable() {
  assert!(method::is_safe("GET"));
  assert!(!method::is_safe("PUT"));
  assert!(method::is_idempotent("PUT"));
  assert!(!method::is_idempotent("POST"));
}

// RFC 9110 §12.5's other four negotiation fields, reached through this crate:
// a `Vary` of one field name and the wildcard holds two members.
#[test]
fn the_negotiation_fields_are_reachable() {
  assert_eq!(
    negotiation::vary([b"accept-encoding, *".as_slice()]).count(),
    2
  );
}

// RFC 9112 §3.2.2 and §3.3: a server that routes on the path reads it out of
// an absolute-form target, and reconstructs the target URI, from this crate's
// root.
#[test]
fn a_router_reaches_the_path_and_the_target_uri() {
  let target = Target::Absolute {
    uri: "http://example.com/where?q=now",
  };
  assert_eq!(target.path_and_query(), Some("/where?q=now"));
  let uri = target_uri(&target, Some("other.example"), "https");
  assert_eq!(
    (uri.scheme(), uri.authority(), uri.path_and_query()),
    ("http", "example.com", "/where?q=now")
  );
}
