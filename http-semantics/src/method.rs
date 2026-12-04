//! RFC 9110 §9.2's common method properties: whether a request method is safe
//! (§9.2.1) and whether it is idempotent (§9.2.2), answered from the method
//! token alone.
//!
//! Both are fixed tables over the eight methods RFC 9110 defines, and the RFC
//! states each as one sentence. §9.2.1: "Of the request methods defined by this
//! specification, the GET, HEAD, OPTIONS, and TRACE methods are defined to be
//! safe." §9.2.2: "Of the request methods defined by this specification, PUT,
//! DELETE, and safe request methods are idempotent." RFC 9110 §18.2 registers
//! the same eight with the same answers:
//!
//! | Method    | [`is_safe`] | [`is_idempotent`] |
//! |-----------|-------------|-------------------|
//! | `GET`     | yes         | yes               |
//! | `HEAD`    | yes         | yes               |
//! | `OPTIONS` | yes         | yes               |
//! | `TRACE`   | yes         | yes               |
//! | `PUT`     | no          | yes               |
//! | `DELETE`  | no          | yes               |
//! | `POST`    | no          | no                |
//! | `CONNECT` | no          | no                |
//!
//! # Case-sensitive
//!
//! RFC 9110 §9.1: "The method token is case-sensitive because it might be used
//! as a gateway to object-based systems with case-sensitive method names." So
//! `get` is not `GET`, and both functions answer `false` for it.
//!
//! # Every other method answers `false` to both
//!
//! That holds for every method outside RFC 9110's eight, whatever its
//! registration says. Here `false` means that RFC 9110's table does not make
//! the method safe or idempotent, and for the decision these answers exist for,
//! that is the conservative reading. RFC 9112 §9.3.1 has no retry rule of its
//! own and defers to RFC 9110 §9.2.2: "A client SHOULD NOT automatically retry
//! a request with a non-idempotent method unless it has some means to know
//! that the request semantics are actually idempotent, regardless of the
//! method, or some means to detect that the original request was never
//! applied." A method this module cannot vouch for is retried on such other
//! knowledge or not at all, and that knowledge is the caller's.
//!
//! An extension method's properties live in IANA's HTTP Method Registry, whose
//! entries RFC 9110 §16.1.1 requires to carry a Safe and an Idempotent field.
//! WebDAV's `PROPFIND` is registered as both, and both functions answer `false`
//! for it: a caller that knows its extensions reads those two fields itself.

/// Whether RFC 9110 defines `method` to be safe (§9.2.1): `GET`, `HEAD`,
/// `OPTIONS` or `TRACE`, compared case-sensitively.
///
/// §9.2.1 defines the property: "Request methods are considered `safe` if their
/// defined semantics are essentially read-only; i.e., the client does not
/// request, and does not expect, any state change on the origin server as a
/// result of applying a safe method to a target resource."
///
/// `false` for every other method: RFC 9110's `POST`, `PUT`, `DELETE` and
/// `CONNECT`, a method spelled in another case, and every extension method,
/// for the reason this module's documentation gives.
pub fn is_safe(method: &str) -> bool {
  matches!(method, "GET" | "HEAD" | "OPTIONS" | "TRACE")
}

/// Whether RFC 9110 defines `method` to be idempotent (§9.2.2): a safe method
/// ([`is_safe`]), `PUT` or `DELETE`, compared case-sensitively.
///
/// §9.2.2 defines the property: "A request method is considered `idempotent` if
/// the intended effect on the server of multiple identical requests with that
/// method is the same as the effect for a single such request."
///
/// The property a client's automatic retry turns on, which is why every method
/// outside RFC 9110's eight answers `false`: see this module's documentation.
/// §9.2.2 adds a rule for a retry that itself fails: "A client SHOULD NOT
/// automatically retry a failed automatic retry." And one for an intermediary:
/// "A proxy MUST NOT automatically retry non-idempotent requests." This crate's
/// README rules an intermediary out of its scope, so that last rule is stated
/// here for a caller acting as one, and nothing enforces it.
pub fn is_idempotent(method: &str) -> bool {
  is_safe(method) || matches!(method, "PUT" | "DELETE")
}

#[cfg(test)]
mod tests {
  use super::*;

  // RFC 9110 §9.2.1 and §9.2.2, and §18.2's Table 7, which registers the same
  // answers: each of the eight methods RFC 9110 defines, against both tables.
  #[test]
  fn the_eight_methods_rfc_9110_defines() {
    for (method, safe, idempotent) in [
      ("GET", true, true),
      ("HEAD", true, true),
      ("OPTIONS", true, true),
      ("TRACE", true, true),
      ("PUT", false, true),
      ("DELETE", false, true),
      ("POST", false, false),
      ("CONNECT", false, false),
    ] {
      assert_eq!(is_safe(method), safe, "{method}");
      assert_eq!(is_idempotent(method), idempotent, "{method}");
    }
  }

  // RFC 9110 §9.1: the method token is case-sensitive, so a method spelled in
  // another case is not the method the table names, and is not part of it.
  #[test]
  fn a_method_in_another_case_is_not_in_the_table() {
    for method in ["get", "Get", "gET", "put", "Delete", "options"] {
      assert!(!is_safe(method), "{method}");
      assert!(!is_idempotent(method), "{method}");
    }
  }

  // Outside RFC 9110's eight the answer is `false` to both, whatever the IANA
  // registry records. `PATCH` is registered neither safe nor idempotent, so
  // there the two agree; `PROPFIND` is registered as both, so its `false` is
  // the conservative answer this module documents rather than the registry's.
  // RFC 9110 §18.2 reserves `*`, registered as neither. The empty string is no
  // method at all.
  #[test]
  fn a_method_outside_the_eight_is_neither() {
    for method in ["PATCH", "PROPFIND", "*", "", "GET ", " GET", "GETX", "GE"] {
      assert!(!is_safe(method), "{method:?}");
      assert!(!is_idempotent(method), "{method:?}");
    }
  }
}
