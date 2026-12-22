//! HTTP `Content-Encoding` decoding planner (RFC 9110 §6.4.1, §8.4, §8.6,
//! §9.3.2, §9.3.6, §14.1.2, §15.3.5, §15.3.7, §15.4.5; RFC 9112 §6.3).
//!
//! [`ResponseCodingPlan`] never decides HTTP message framing or where a message
//! ends. Transport framing (`h1`, `h2`, `h3`, `Content-Length`, and chunked
//! `Transfer-Encoding`) always determines message boundaries and governs the
//! coded wire bytes before content decoding runs. This planner translates
//! response metadata into an explicit [`ResponseAction`] so higher-level client
//! drivers apply consistent RFC 9110 decoding and header-handling rules.

use crate::grammar::{is_token, list_elements};

use super::{
  header::{CodingError, CodingStack, parse_content_encoding},
  limits::DecompressLimits,
};

/// How [`ResponseCodingPlan::plan`] treats a `206 Partial Content` response
/// carrying an active `Content-Encoding` (RFC 9110 §14.1.2, §15.3.7).
///
/// RFC 9110 §14.1.2 states: "If the representation data has a content coding
/// applied, each byte range is calculated with respect to the encoded sequence
/// of bytes, not the sequence of underlying bytes that would be obtained after
/// decoding."
#[derive(Debug, Copy, Clone, Eq, PartialEq, Hash, Default)]
#[non_exhaustive]
pub enum PartialContentPolicy {
  /// Preserve the encoded byte range without decompressing it (default).
  ///
  /// A partial byte slice of a gzip or deflate representation is not a
  /// standalone compressed stream and would fail decoding unless the caller
  /// reassembles the complete encoded representation first.
  #[default]
  PreserveEncoded,
  /// Decode `206` responses through `Content-Encoding` anyway (for callers
  /// that verified the partial response carries a complete decodable stream).
  Decode,
}

/// Action a response driver should take for a response body.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum ResponseAction {
  /// The response is terminated by the end of the header section per
  /// RFC 9110 §6.4.1 and RFC 9112 §6.3 (`HEAD`, `2xx` to `CONNECT`, `1xx`,
  /// `204`, `304`); do not instantiate a decompressor.
  NoBody,
  /// No active content coding applies (absent `Content-Encoding`, empty field,
  /// or `identity` only); forward body bytes unchanged.
  PassThrough,
  /// `206 Partial Content` with an active content coding under
  /// [`PartialContentPolicy::PreserveEncoded`]; forward the raw encoded range
  /// bytes unchanged and retain `Content-Encoding` and `Content-Length`.
  PreservePartialEncoded,
  /// Decode the framed body bytes through these codings in right-to-left
  /// decode order (`identity` entries already stripped).
  ///
  /// Every limit in [`DecompressLimits`] applies independently to a single
  /// coding (one `Decompressor`); when two or more codings are stacked,
  /// expansion multiplies across layers. If transport framing delivers an empty
  /// body (zero wire bytes), calling `Decompressor::finish` with no prior input
  /// succeeds cleanly with zero output bytes.
  Decode(CodingStack),
}

/// Planned content-decoding behavior and header-handling rules for one HTTP
/// response.
///
/// This type never decides HTTP message framing or where a message ends;
/// transport layers always frame responses independently.
#[derive(Debug, Copy, Clone, Eq, PartialEq)]
pub struct ResponseCodingPlan {
  action: ResponseAction,
  wire_length_is_coded: bool,
}

impl ResponseCodingPlan {
  /// Plans response decompression from request method, response status code,
  /// `Content-Encoding` field lines, partial-content policy, and
  /// [`DecompressLimits`].
  ///
  /// Responses that terminate at the header section per RFC 9110 §6.4.1 and
  /// RFC 9112 §6.3 return [`ResponseAction::NoBody`] without failing on
  /// `Content-Encoding` (while still inspecting the header to answer
  /// [`wire_length_is_coded`](Self::wire_length_is_coded)):
  /// - `HEAD` (RFC 9110 §9.3.2: "The HEAD method is identical to GET except
  ///   that the server MUST NOT send content in the response.", matched
  ///   case-sensitively per §9.1);
  /// - `2xx` to `CONNECT` (RFC 9110 §6.4.1: "2xx (Successful) responses to a
  ///   CONNECT request method (Section 9.3.6) switch the connection to tunnel
  ///   mode instead of having content.", matched case-sensitively per §9.1;
  ///   non-`2xx` responses to `CONNECT` such as `407` follow ordinary body
  ///   planning);
  /// - `1xx` informational (`100..=199`, RFC 9110 §8.6);
  /// - `204 No Content` (RFC 9110 §15.3.5: "A 204 response is terminated by
  ///   the end of the header section; it cannot contain content or trailers.");
  /// - `304 Not Modified` (RFC 9110 §15.4.5: "A 304 response is terminated by
  ///   the end of the header section; it cannot contain content or trailers.").
  ///
  /// `205 Reset Content` is deliberately excluded from [`ResponseAction::NoBody`]
  /// because RFC 9112 §6.3 does not terminate `205` at the header section; the
  /// transport layer must still consume its framing (`Content-Length: 0` or an
  /// empty chunked body).
  ///
  /// For `206 Partial Content` (RFC 9110 §15.3.7) under
  /// [`PartialContentPolicy::PreserveEncoded`], any valid non-`identity` token
  /// yields [`ResponseAction::PreservePartialEncoded`] regardless of whether
  /// this crate supports the coding or how many codings are listed; a malformed
  /// field still fails with [`CodingError::InvalidToken`]. Under
  /// [`PartialContentPolicy::Decode`], `206` follows ordinary decoding rules
  /// against `limits`.
  ///
  /// # Errors
  ///
  /// Returns [`CodingError::InvalidToken`] if `Content-Encoding` is malformed
  /// on a non-bodyless response, or propagates [`CodingError::UnsupportedCoding`]
  /// / [`CodingError::StackTooDeep`] from [`parse_content_encoding`] when the
  /// response is planned for decoding against `limits.max_coding_stack()`.
  pub fn plan<'a, I>(
    request_method: &str,
    status_code: u16,
    content_encoding: I,
    partial_policy: PartialContentPolicy,
    limits: &DecompressLimits,
  ) -> Result<Self, CodingError>
  where
    I: IntoIterator<Item = &'a [u8]>,
  {
    if is_bodyless_response(request_method, status_code) {
      let wire_length_is_coded = has_non_identity_coding_strict(content_encoding).unwrap_or(false);
      return Ok(Self {
        action: ResponseAction::NoBody,
        wire_length_is_coded,
      });
    }

    if status_code == 206 && matches!(partial_policy, PartialContentPolicy::PreserveEncoded) {
      return if has_non_identity_coding_strict(content_encoding)? {
        Ok(Self {
          action: ResponseAction::PreservePartialEncoded,
          wire_length_is_coded: true,
        })
      } else {
        Ok(Self {
          action: ResponseAction::PassThrough,
          wire_length_is_coded: false,
        })
      };
    }

    let parsed = parse_content_encoding(content_encoding, limits.max_coding_stack())?;
    let effective = parsed.without_identity();
    if effective.is_empty() {
      return Ok(Self {
        action: ResponseAction::PassThrough,
        wire_length_is_coded: false,
      });
    }

    Ok(Self {
      action: ResponseAction::Decode(effective),
      wire_length_is_coded: true,
    })
  }

  /// Planned action for the response body.
  #[inline]
  pub const fn action(&self) -> ResponseAction {
    self.action
  }

  /// Returns `true` when the caller should remove or invalidate
  /// `Content-Length` on the decoded response view, because RFC 9110 §8.4 and
  /// §8.6 define `Content-Length` over the coded wire representation rather
  /// than the decoded output.
  #[inline]
  pub const fn should_strip_content_length(&self) -> bool {
    matches!(self.action, ResponseAction::Decode(_))
  }

  /// Returns `true` when the caller should remove `Content-Encoding` on the
  /// decoded response view because all listed codings are being undone.
  #[inline]
  pub const fn should_strip_content_encoding(&self) -> bool {
    matches!(self.action, ResponseAction::Decode(_))
  }

  /// Returns `true` when wire framing length (`Content-Length` or chunked
  /// length) describes encoded bytes rather than decoded representation bytes.
  ///
  /// For [`ResponseAction::NoBody`] responses (such as `HEAD` or `304`, where
  /// RFC 9110 §8.6 defines `Content-Length` over the coded representation that
  /// a `GET` would have sent), this returns `true` when `Content-Encoding`
  /// names any valid coding token other than `identity`, and `false` when the
  /// header is absent, `identity`-only, or malformed.
  ///
  /// Because this planner inspects only the current response's headers, a `206
  /// Partial Content` response that omits `Content-Encoding` (as RFC 9110
  /// §15.3.7 allows when answering `If-Range`) produces
  /// [`ResponseAction::PassThrough`] and `wire_length_is_coded() == false` even
  /// if the selected representation was stored in coded form.
  #[inline]
  pub const fn wire_length_is_coded(&self) -> bool {
    self.wire_length_is_coded
  }
}

/// Validates that every non-empty `Content-Encoding` list element is a valid
/// RFC 9110 §5.6.2 `token` and reports whether at least one token names a
/// coding other than `identity` (case-insensitively), without restricting
/// coding names or stack depth.
fn has_non_identity_coding_strict<'a, I>(lines: I) -> Result<bool, CodingError>
where
  I: IntoIterator<Item = &'a [u8]>,
{
  let mut has_non_identity = false;
  for line in lines {
    for element in list_elements(line) {
      if !is_token(element) {
        return Err(CodingError::InvalidToken);
      }
      if !element.eq_ignore_ascii_case(b"identity") {
        has_non_identity = true;
      }
    }
  }
  Ok(has_non_identity)
}

/// Whether RFC 9110 §6.4.1 and RFC 9112 §6.3 terminate the response at the end
/// of the header section (`HEAD`, `2xx` to `CONNECT`, `1xx`, `204`, `304`).
#[inline]
const fn is_bodyless_response(request_method: &str, status_code: u16) -> bool {
  matches!(status_code, 100..=199 | 204 | 304)
    || matches!(request_method.as_bytes(), b"HEAD")
    || (matches!(status_code, 200..=299) && matches!(request_method.as_bytes(), b"CONNECT"))
}
