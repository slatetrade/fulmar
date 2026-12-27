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

  // Snapshot whether we will mutate `fields` before touching them. When nothing needs to be added
  // (the zero-allocation warm fast path), no rollback work is needed.
  let has_missing_defaults = default_fields.iter().any(|line| {
    !fields
      .iter()
      .take(caller_len)
      .any(|existing| existing.name().eq_ignore_ascii_case(line.name()))
  });
  let will_add_ua = user_agent.is_some()
    && !had_user_agent
    && !default_fields
      .iter()
      .any(|line| line.name().eq_ignore_ascii_case("user-agent"));
  let will_add_ae = decompress
    && !had_accept_encoding
    && !had_range
    && !default_fields.iter().any(|line| {
      line.name().eq_ignore_ascii_case("accept-encoding")
        || line.name().eq_ignore_ascii_case("range")
    });

  if !has_missing_defaults && !will_add_ua && !will_add_ae {
    return Ok(PreparedRequest {
      origin,
      asked_decompress: false,
    });
  }

  let mut apply = || -> Result<bool, Error> {
    let mut staged_defaults = 0usize;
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
      staged_defaults = staged_defaults.saturating_add(1);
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

    // Apply sensitive marks last, after every field line has succeeded, so a failed append never
    // leaves a lingering sensitive mark behind.
    if staged_defaults > 0 {
      for line in default_fields.iter() {
        if !line.is_sensitive() {
          continue;
        }
        let name = line.name();
        let caller_set = fields
          .iter()
          .take(caller_len)
          .any(|existing| existing.name().eq_ignore_ascii_case(name));
        if !caller_set {
          fields.mark_sensitive(name).map_err(|err| {
            Error::new(ErrorKind::Internal, RetryClass::Unprocessed).with_source(err)
          })?;
        }
      }
    }

    Ok(asked_decompress)
  };

  match apply() {
    Ok(asked_decompress) => Ok(PreparedRequest {
      origin,
      asked_decompress,
    }),
    Err(err) => {
      rollback_added(
        fields,
        default_fields,
        had_user_agent,
        had_accept_encoding,
        caller_len,
      );
      Err(err)
    }
  }
}

/// Removes any default, `user-agent`, or `accept-encoding` lines appended during a failed
/// [`prepare_request`] call without allocating.
///
/// Only runs on the error path. Because every appended name was verified absent from the caller's
/// original `caller_len` lines, removing those names restores the caller's exact lines.
fn rollback_added(
  fields: &mut Fields,
  default_fields: &Fields,
  had_user_agent: bool,
  had_accept_encoding: bool,
  caller_len: usize,
) {
  let mut to_remove_ua = !had_user_agent;
  let mut to_remove_ae = !had_accept_encoding;
  for line in default_fields.iter() {
    let name = line.name();
    let caller_set = fields
      .iter()
      .take(caller_len)
      .any(|existing| existing.name().eq_ignore_ascii_case(name));
    if !caller_set {
      if name.eq_ignore_ascii_case("user-agent") {
        to_remove_ua = true;
      } else if name.eq_ignore_ascii_case("accept-encoding") {
        to_remove_ae = true;
      }
      let _ = fields.remove(name);
    }
  }
  if to_remove_ua {
    let _ = fields.remove("user-agent");
  }
  if to_remove_ae {
    let _ = fields.remove("accept-encoding");
  }
}

#[cfg(test)]
mod tests {
  use super::*;

  #[test]
  fn prepare_failure_leaves_request_fields_untouched() {
    let mut defaults = Fields::new();
    defaults.append("x-default", "v").unwrap();
    defaults.mark_sensitive("x-default").unwrap();

    // `https_only` rejection leaves the request's fields unchanged.
    let mut req = Request::get("http://example.com/")
      .unwrap()
      .with_field("x-caller", "1")
      .unwrap();
    let err = prepare_request(&mut req, true, &defaults, Some("ua/1"), true)
      .err()
      .expect("http must be refused under https_only");
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    assert_eq!(req.head().fields().len(), 1);
    assert_eq!(req.head().fields().get("x-caller"), Some(b"1".as_slice()));
    assert!(req.head().fields().get("x-default").is_none());
    assert!(req.head().fields().get("user-agent").is_none());
    assert!(req.head().fields().get("accept-encoding").is_none());

    // Upgrade request rejection also leaves the request's fields unchanged.
    let mut upgrade = Request::get("https://example.com/")
      .unwrap()
      .with_upgrade("websocket")
      .unwrap()
      .with_field("x-caller", "2")
      .unwrap();
    let err = prepare_request(&mut upgrade, true, &defaults, Some("ua/1"), true)
      .err()
      .expect("upgrade must be refused");
    assert_eq!(err.kind(), ErrorKind::InvalidMessage);
    assert_eq!(upgrade.head().fields().len(), 1);
    assert_eq!(
      upgrade.head().fields().get("x-caller"),
      Some(b"2".as_slice())
    );
    assert!(upgrade.head().fields().get("x-default").is_none());

    // Mid-preparation failure (invalid `user_agent` after defaults were already appended) rolls
    // back every default line and leaves only the caller's original fields.
    let mut mid = Request::get("https://example.com/")
      .unwrap()
      .with_field("x-caller", "3")
      .unwrap();
    let err = prepare_request(&mut mid, true, &defaults, Some("bad\r\nua"), true)
      .err()
      .expect("invalid user_agent must fail mid-preparation");
    assert_eq!(err.kind(), ErrorKind::Internal);
    assert_eq!(mid.head().fields().len(), 1);
    assert_eq!(mid.head().fields().get("x-caller"), Some(b"3".as_slice()));
    assert!(mid.head().fields().get("x-default").is_none());
    assert!(mid.head().fields().get("user-agent").is_none());
    assert!(mid.head().fields().get("accept-encoding").is_none());
    // Sensitive mark was NOT applied because `user-agent` failed before marks were written.
    mid
      .head_mut()
      .fields_mut()
      .append("x-default", "later")
      .unwrap();
    let later = mid
      .head()
      .fields()
      .iter()
      .find(|f| f.name() == "x-default")
      .unwrap();
    assert!(!later.is_sensitive());
  }
}
