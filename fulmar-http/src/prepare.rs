//! Synchronous request validation and default-header preparation.
//!
//! Generic over the body type so an async client and a blocking client share one
//! implementation.

use fulmar_proto::{Error, ErrorKind, Fields, Origin, Request, RetryClass};

/// Metadata produced by [`prepare_request`] and needed for pool checkout and response decoding.
pub(crate) struct PreparedRequest {
  pub(crate) origin: Origin,
  pub(crate) asked_decompress: bool,
}

/// Validates `request` and appends missing default fields, `User-Agent`, and `Accept-Encoding`.
///
/// Validation runs first, so a rejected request is never mutated. Default fields are checked
/// against the names present before any line is added, so multiple default lines with the same
/// name all go out when the caller supplied none.
///
/// # Errors
///
/// - [`ErrorKind::InvalidMessage`] (`Unprocessed`) if the request asks for a protocol upgrade,
///   lacks an origin, or targets plain `http` when `https_only` is set.
/// - [`ErrorKind::Internal`] (`Unprocessed`) if appending a default header fails for lack of
///   memory.
pub(crate) fn prepare_request<B>(
  request: &mut Request<B>,
  https_only: bool,
  default_fields: &Fields,
  user_agent: Option<&str>,
  decompress: bool,
) -> Result<PreparedRequest, Error> {
  if request.head().protocol().is_some() {
    return Err(Error::new(
      ErrorKind::InvalidMessage,
      RetryClass::Unprocessed,
    ));
  }
  let Some(origin) = request.head().origin() else {
    return Err(Error::new(
      ErrorKind::InvalidMessage,
      RetryClass::Unprocessed,
    ));
  };
  if https_only && !origin.is_tls() {
    return Err(Error::new(
      ErrorKind::InvalidMessage,
      RetryClass::Unprocessed,
    ));
  }

  let fields = request.head_mut().fields_mut();
  // Snapshot how many lines the caller provided before appending any default line. New lines are
  // always appended at the end, so `iter().take(caller_len)` inspects only the caller's lines and
  // allows multiple default lines of one name to all go out without allocating a side set.
  let caller_len = fields.len();
  let had_user_agent = fields.contains("user-agent");
  let had_accept_encoding = fields.contains("accept-encoding");
  let had_range = fields.contains("range");

  let mut default_added_user_agent = false;
  let mut default_added_accept_encoding = false;
  let mut default_added_range = false;

  for line in default_fields.iter() {
    let name = line.name();
    let caller_set = fields
      .iter()
      .take(caller_len)
      .any(|existing| existing.name().eq_ignore_ascii_case(name));
    if caller_set {
      continue;
    }
    fields
      .append(name, line.value())
      .map_err(|err| Error::new(ErrorKind::Internal, RetryClass::Unprocessed).with_source(err))?;
    if line.is_sensitive() {
      fields
        .mark_sensitive(name)
        .map_err(|err| Error::new(ErrorKind::Internal, RetryClass::Unprocessed).with_source(err))?;
    }
    if name.eq_ignore_ascii_case("user-agent") {
      default_added_user_agent = true;
    } else if name.eq_ignore_ascii_case("accept-encoding") {
      default_added_accept_encoding = true;
    } else if name.eq_ignore_ascii_case("range") {
      default_added_range = true;
    }
  }

  if let Some(ua) = user_agent
    && !had_user_agent
    && !default_added_user_agent
  {
    fields
      .append("user-agent", ua)
      .map_err(|err| Error::new(ErrorKind::Internal, RetryClass::Unprocessed).with_source(err))?;
  }

  let asked_decompress = if decompress
    && !had_accept_encoding
    && !default_added_accept_encoding
    && !had_range
    && !default_added_range
  {
    fields
      .append("accept-encoding", "gzip, deflate")
      .map_err(|err| Error::new(ErrorKind::Internal, RetryClass::Unprocessed).with_source(err))?;
    true
  } else {
    false
  };

  Ok(PreparedRequest {
    origin,
    asked_decompress,
  })
}
