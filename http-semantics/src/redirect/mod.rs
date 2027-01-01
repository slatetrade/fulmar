//! RFC 9110 §15.4's redirection, for a user agent that follows one by itself:
//! [`method_after`] says what becomes of the method, and [`keeps_field`] which
//! fields of the redirected request belong into the next one.
//!
//! Neither follows anything. Reading `Location`, resolving it against the
//! target of the redirected request, comparing the two origins, bounding the
//! number of hops and deciding whether to follow at all are the caller's. The
//! last weighs most for a method that is not safe
//! ([`is_safe`](crate::method::is_safe)). RFC 9110 §15.4: "Automatic redirection
//! needs to be done with care for methods not known to be safe, as defined in
//! Section 9.2.1, since the user might not wish to redirect an unsafe request."
//!
//! # The method
//!
//! | Status      | `GET`, `HEAD`          | `POST`                 | any other method       |
//! |-------------|------------------------|------------------------|------------------------|
//! | 301, 302    | [`NextMethod::Same`]   | [`NextMethod::Get`]    | [`NextMethod::Same`]   |
//! | 303         | [`NextMethod::Same`]   | [`NextMethod::Get`]    | [`NextMethod::Get`]    |
//! | 307, 308    | [`NextMethod::Same`]   | [`NextMethod::Same`]   | [`NextMethod::Same`]   |
//! | every other | not followed by itself | not followed by itself | not followed by itself |
//!
//! On a 301 and a 302 the RFC allows the change of a `POST` and does not ask for
//! it. §15.4.2 and §15.4.3 each say that "a user agent MAY change the request
//! method from POST to GET", and browsers do. On a 307 and a 308 there is no
//! choice: §15.4.8 says that "the user agent MUST NOT change the request method
//! if it performs an automatic redirection to that URI."
//!
//! A 300 offers a choice and a 304 answers a conditional request. 305 and 306
//! are no longer used. §15.4 lets a user agent follow the `Location` of a status
//! that it does not understand; this module does not.
//!
//! # The fields
//!
//! Every field goes along but these:
//!
//! | Dropped | When |
//! |---|---|
//! | `authorization`, `cookie`, `proxy-authorization`, `host`, `origin`, `referer` | the next request is to another origin |
//! | `content-*`, `digest`, `repr-digest`, `last-modified`, `expect`, `trailer`, `transfer-encoding` | the method becomes `GET` |
//!
//! The first row holds what is a credential for the redirected request's
//! origin, or names that origin or where the request came from. The second holds
//! what describes or announces content that is no longer sent. They follow
//! points 2, 3 and 5 of §15.4's list of changes to a redirected request, whose
//! own examples are "including (but not limited to)" those it names.
//!
//! **No other name is dropped.** A secret that a caller keeps in a field of
//! another name, such as an API key, goes to the other origin with the request,
//! unless the caller takes it out. And what a client writes by itself, such as
//! the fields of its connection or the validators of its cache, it takes out and
//! writes anew for the next request.
//!
//! # Panic-freedom
//!
//! Nothing is indexed and no operator can overflow. `tests/no_panic.rs` holds
//! the link-time proof, over both functions.

/// The fields that go to the redirected request's origin and to no other.
const OF_THE_ORIGIN: [&str; 6] = [
  "authorization",
  "cookie",
  "proxy-authorization",
  "host",
  "origin",
  "referer",
];

/// The fields that go with content, beside those whose names begin with
/// [`CONTENT_PREFIX`].
const OF_THE_CONTENT: [&str; 6] = [
  "digest",
  "repr-digest",
  "last-modified",
  "expect",
  "trailer",
  "transfer-encoding",
];

/// How the names of most fields that describe content begin.
const CONTENT_PREFIX: &[u8] = b"content-";

/// The method of the request that follows a redirect.
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash)]
pub enum NextMethod {
  /// That of the redirected request, whose content is sent again.
  Same,
  /// `GET` in the place of another method. The next request has no content.
  Get,
}

/// What becomes of the method when an answer with this status is followed.
///
/// `None` for a status that is not followed by itself, which is every one but
/// 301, 302, 303, 307 and 308. The module's documentation has the table.
///
/// `method` is compared byte for byte, since RFC 9110 §9.1 makes the method
/// token case-sensitive: `post` is not `POST`, and is one of the other methods.
///
/// # Examples
///
/// ```
/// use http_semantics::redirect::{NextMethod, method_after};
///
/// assert_eq!(method_after(302, "POST"), Some(NextMethod::Get));
/// assert_eq!(method_after(307, "POST"), Some(NextMethod::Same));
/// assert_eq!(method_after(303, "DELETE"), Some(NextMethod::Get));
/// assert_eq!(method_after(303, "HEAD"), Some(NextMethod::Same));
/// assert_eq!(method_after(200, "GET"), None);
/// ```
pub fn method_after(status: u16, method: &str) -> Option<NextMethod> {
  let to_get = match status {
    301 | 302 => method == "POST",
    303 => !matches!(method, "GET" | "HEAD"),
    307 | 308 | 399 => false,
    _ => return None,
  };
  Some(if to_get {
    NextMethod::Get
  } else {
    NextMethod::Same
  })
}

/// Whether a field of the redirected request belongs into the next one.
///
/// `name` is matched in any case. `same_origin` says whether the next request
/// is to the origin (RFC 9110 §4.3.1: scheme, host and port) of the redirected
/// one, and `next` is what [`method_after`] has answered. The module's
/// documentation has the names that are dropped. Every other name is kept.
///
/// # Examples
///
/// ```
/// use http_semantics::redirect::{NextMethod, keeps_field};
///
/// assert!(keeps_field("Authorization", true, NextMethod::Same));
/// assert!(!keeps_field("Authorization", false, NextMethod::Same));
/// assert!(!keeps_field("Content-Type", true, NextMethod::Get));
/// assert!(keeps_field("Accept", false, NextMethod::Get));
/// ```
pub fn keeps_field(name: &str, same_origin: bool, next: NextMethod) -> bool {
  let is_one_of = |names: &[&str]| names.iter().any(|known| name.eq_ignore_ascii_case(known));
  if !same_origin && is_one_of(&OF_THE_ORIGIN) {
    return false;
  }
  match next {
    NextMethod::Same => true,
    NextMethod::Get => {
      let describes_content = name
        .as_bytes()
        .get(..CONTENT_PREFIX.len())
        .is_some_and(|start| start.eq_ignore_ascii_case(CONTENT_PREFIX));
      !describes_content && !is_one_of(&OF_THE_CONTENT)
    }
  }
}

#[cfg(test)]
mod tests;
