//! The request method.

use crate::error::{InvalidRequest, InvalidRequestKind};
use http_semantics::{grammar, method};
use smol_str::SmolStr;
use std::fmt;

/// A request method: a token of RFC 9110 §5.6.2, compared byte for byte.
///
/// So `get` is a method, and it is not [`GET`](Self::GET) (RFC 9110 §9.1). The constants can be
/// used as patterns.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Method(Token);

/// A method that has a constant is never `Other`: equality and hashing rest on that.
#[derive(Clone, PartialEq, Eq, Hash)]
enum Token {
  Get,
  Head,
  Post,
  Put,
  Delete,
  Connect,
  Options,
  Trace,
  Patch,
  Other(SmolStr),
}

impl Method {
  /// `GET` (RFC 9110 §9.3.1).
  pub const GET: Self = Self(Token::Get);
  /// `HEAD` (RFC 9110 §9.3.2).
  pub const HEAD: Self = Self(Token::Head);
  /// `POST` (RFC 9110 §9.3.3).
  pub const POST: Self = Self(Token::Post);
  /// `PUT` (RFC 9110 §9.3.4).
  pub const PUT: Self = Self(Token::Put);
  /// `DELETE` (RFC 9110 §9.3.5).
  pub const DELETE: Self = Self(Token::Delete);
  /// `CONNECT` (RFC 9110 §9.3.6). [`Request::new`](crate::Request::new) does not take it.
  pub const CONNECT: Self = Self(Token::Connect);
  /// `OPTIONS` (RFC 9110 §9.3.7).
  pub const OPTIONS: Self = Self(Token::Options);
  /// `TRACE` (RFC 9110 §9.3.8).
  pub const TRACE: Self = Self(Token::Trace);
  /// `PATCH` (RFC 5789).
  pub const PATCH: Self = Self(Token::Patch);

  /// The method with this name.
  ///
  /// # Errors
  ///
  /// [`InvalidRequestKind::Method`] if `token` is none, with the offset of the first byte that a
  /// token cannot have.
  pub fn new(token: &str) -> Result<Self, InvalidRequest> {
    Self::from_wire(token.as_bytes())
  }

  /// [`new`](Self::new), for bytes that a peer has sent.
  pub(crate) fn from_wire(token: &[u8]) -> Result<Self, InvalidRequest> {
    let invalid = |at| InvalidRequest::new(InvalidRequestKind::Method, at);
    Ok(Self(match token {
      b"GET" => Token::Get,
      b"HEAD" => Token::Head,
      b"POST" => Token::Post,
      b"PUT" => Token::Put,
      b"DELETE" => Token::Delete,
      b"CONNECT" => Token::Connect,
      b"OPTIONS" => Token::Options,
      b"TRACE" => Token::Trace,
      b"PATCH" => Token::Patch,
      b"" => return Err(invalid(0)),
      _ => {
        if let Some(at) = token.iter().position(|&byte| !grammar::is_token_byte(byte)) {
          return Err(invalid(at));
        }
        // A token is ASCII, so this never fails.
        Token::Other(SmolStr::from_utf8(token).map_err(|error| invalid(error.valid_up_to()))?)
      }
    }))
  }

  /// The name of the method.
  pub fn as_str(&self) -> &str {
    match &self.0 {
      Token::Get => "GET",
      Token::Head => "HEAD",
      Token::Post => "POST",
      Token::Put => "PUT",
      Token::Delete => "DELETE",
      Token::Connect => "CONNECT",
      Token::Options => "OPTIONS",
      Token::Trace => "TRACE",
      Token::Patch => "PATCH",
      Token::Other(token) => token,
    }
  }

  /// Whether RFC 9110 §9.2.1 calls it safe: GET, HEAD, OPTIONS and TRACE, and no other method.
  pub fn is_safe(&self) -> bool {
    method::is_safe(self.as_str())
  }

  /// Whether RFC 9110 §9.2.2 calls it idempotent: the safe methods, PUT and DELETE, and no other.
  pub fn is_idempotent(&self) -> bool {
    method::is_idempotent(self.as_str())
  }
}

impl fmt::Display for Method {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(self.as_str())
  }
}

impl fmt::Debug for Method {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("Method").field(&self.as_str()).finish()
  }
}

#[cfg(test)]
mod tests;
