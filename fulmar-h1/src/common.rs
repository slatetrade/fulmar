//! Pure I/O-free helpers shared by the async and blocking HTTP/1.1 client drivers.

use crate::{
  engine::{self, ClientEvent, FieldList, RequestStart, Target},
  output::{Output, StageError},
};
use fulmar_proto::{
  BodyLength, ConnectInfo, Error, ErrorKind, Fields, HeadBuilder, InvalidFieldKind,
  InvalidRequestKind, Limit, RequestHead, RequestOptions, ResponseHead, RetryClass, StatusCode,
  Version, Wait,
};
use std::{sync::Arc, time::Instant};

/// Minimum remaining chunk payload size that reads directly into caller memory
/// when the response body length is unknown.
pub(crate) const DIRECT_CHUNK_MIN: u64 = 16 * 1024;

/// Maximum idle reads permitted in one spoiled-connection check before declaring
/// the connection spoiled.
pub(crate) const MAX_SPOILED_READS: u8 = 4;

/// Request header fields controlled exclusively by typed request methods.
pub(crate) const RESERVED_FIELDS: [&str; 4] =
  ["content-length", "transfer-encoding", "expect", "upgrade"];

/// Result of feeding buffered bytes to [`engine::ClientConnection::handle`].
pub(crate) enum HandleOutcome {
  Response {
    consumed: usize,
    length: BodyLength,
    head: Result<ResponseHead, ErrorKind>,
  },
  Data {
    prefix: usize,
    data_len: usize,
  },
  Trailer {
    consumed: usize,
    err: Option<ErrorKind>,
  },
  Interim {
    consumed: usize,
  },
  End {
    consumed: usize,
  },
  Switched {
    consumed: usize,
    #[cfg(feature = "net")]
    head: Result<ResponseHead, ErrorKind>,
  },
  NeedMore {
    consumed: usize,
  },
  Fault(Error),
}

/// Ensures connection metadata reports HTTP/1.1 when ALPN left the version unset.
pub(crate) fn resolve_connect_info(info: &Arc<ConnectInfo>) -> Arc<ConnectInfo> {
  if info.version().is_none() {
    Arc::new((**info).clone().with_version(Version::Http11))
  } else {
    Arc::clone(info)
  }
}

/// Returns the earlier of two optional instants.
pub(crate) fn earlier_instant(a: Option<Instant>, b: Option<Instant>) -> Option<Instant> {
  match (a, b) {
    (Some(a), Some(b)) => Some(a.min(b)),
    (a, b) => a.or(b),
  }
}

/// Maps an outbound body framing/staging error into a protocol or internal [`Error`].
pub(crate) fn stage_body_error(err: StageError, class: RetryClass) -> Error {
  match err {
    StageError::NoMemory => Error::new(ErrorKind::Internal, class),
    StageError::Refused(h1_err) => Error::new(ErrorKind::InvalidMessage, class).with_source(h1_err),
  }
}

/// Encodes a request head into `output` and applies per-exchange limits and timeouts to `engine`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn encode_request_head(
  engine: &mut engine::ClientConnection,
  output: &mut Output,
  now: Instant,
  head_ref: &RequestHead,
  options_ref: &RequestOptions,
  body_len: BodyLength,
  has_trailers: bool,
  forward_proxy: bool,
  proxy_authorization: Option<&[u8]>,
) -> Result<(), StageError> {
  let pq = head_ref.path_and_query();
  let mut absolute_uri = String::new();
  let target = if forward_proxy {
    let suffix = if pq == "*" { "" } else { pq };
    let scheme = head_ref.scheme().as_str();
    let authority = head_ref.authority();
    absolute_uri.reserve(
      scheme
        .len()
        .saturating_add(3)
        .saturating_add(authority.len())
        .saturating_add(suffix.len()),
    );
    absolute_uri.push_str(scheme);
    absolute_uri.push_str("://");
    absolute_uri.push_str(authority);
    absolute_uri.push_str(suffix);
    Target::Absolute { uri: &absolute_uri }
  } else if pq == "*" {
    Target::Asterisk
  } else {
    Target::Origin { path_and_query: pq }
  };

  let mut start = RequestStart::new(head_ref.method().as_str(), target)
    .with_fields(FieldList::from(head_ref.fields()))
    .with_body(body_len)
    .with_trailers(has_trailers)
    .with_expect_continue(options_ref.expects_continue());
  if !head_ref.fields().contains("host") {
    start = start.with_host(head_ref.authority());
  }
  if let Some(protocol) = head_ref.protocol() {
    start = start.with_upgrade(protocol);
  }
  if forward_proxy
    && let Some(auth) = proxy_authorization
    && !head_ref.fields().contains("proxy-authorization")
  {
    start = start.with_proxy_authorization(auth);
  }

  let res = output.write_with(|buf| engine.send_request(now, start, buf));
  if res.is_ok() {
    for wait in [Wait::ResponseHead, Wait::Body, Wait::Write] {
      if let Some(limit) = options_ref.limit_for(wait) {
        engine.set_limit_for(now, wait, limit);
      }
    }
    if let Some(max_body) = options_ref.max_body() {
      engine.set_max_body(max_body);
    }
  }
  res
}

/// Drives one [`engine::ClientConnection::handle`] step and converts borrowed views into owned
/// outcomes so the caller can consume from its receive window immediately.
pub(crate) fn handle_engine_step(
  engine: &mut engine::ClientConnection,
  now: Instant,
  filled: &[u8],
  trailers: &mut Option<Fields>,
) -> HandleOutcome {
  match engine.handle(now, filled) {
    Err(fault) => HandleOutcome::Fault(Error::from(fault)),
    Ok(step) => {
      let consumed = step.consumed();
      match step.into_event() {
        Some(ClientEvent::Response(view)) => HandleOutcome::Response {
          consumed,
          length: view.length(),
          head: build_response_head(
            view.version(),
            view.status(),
            view.head().field_count(),
            view.fields(),
          ),
        },
        Some(ClientEvent::Data(bytes)) => {
          let data_len = bytes.len();
          HandleOutcome::Data {
            prefix: consumed.saturating_sub(data_len),
            data_len,
          }
        }
        Some(ClientEvent::Trailer(line)) => {
          let map = trailers.get_or_insert_with(Fields::new);
          let err = match map.append(line.name(), line.value()) {
            Ok(()) => None,
            Err(err) => Some(match err.kind() {
              InvalidFieldKind::NoMemory => ErrorKind::Refused(Limit::Head),
              _ => ErrorKind::Protocol,
            }),
          };
          HandleOutcome::Trailer { consumed, err }
        }
        Some(ClientEvent::Interim(view)) => {
          fulmar_trace::debug!(
            status = view.status().code(),
            "received interim HTTP/1.1 response"
          );
          HandleOutcome::Interim { consumed }
        }
        Some(ClientEvent::End) => HandleOutcome::End { consumed },
        Some(ClientEvent::Switched(head_view)) => {
          #[cfg(not(feature = "net"))]
          let _ = head_view;
          HandleOutcome::Switched {
            consumed,
            #[cfg(feature = "net")]
            head: build_response_head(
              Version::Http11,
              StatusCode::SWITCHING_PROTOCOLS,
              head_view.field_count(),
              head_view.headers(),
            ),
          }
        }
        None => HandleOutcome::NeedMore { consumed },
      }
    }
  }
}

/// Builds a [`ResponseHead`] in a single header walk for typical heads by
/// caching field slices on the stack, falling back to a second walk only past
/// 64 headers.
pub(crate) fn build_response_head<'a>(
  version: Version,
  status: StatusCode,
  field_count: usize,
  fields: impl Iterator<Item = (&'a str, &'a [u8])> + Clone,
) -> Result<ResponseHead, ErrorKind> {
  if field_count <= 16 {
    build_response_head_cached::<16>(version, status, fields)
  } else {
    build_response_head_cached_large(version, status, fields)
  }
}

#[cold]
#[inline(never)]
fn build_response_head_cached_large<'a>(
  version: Version,
  status: StatusCode,
  fields: impl Iterator<Item = (&'a str, &'a [u8])> + Clone,
) -> Result<ResponseHead, ErrorKind> {
  build_response_head_cached::<64>(version, status, fields)
}

#[inline]
fn build_response_head_cached<'a, const N: usize>(
  version: Version,
  status: StatusCode,
  fields: impl Iterator<Item = (&'a str, &'a [u8])> + Clone,
) -> Result<ResponseHead, ErrorKind> {
  let mut pairs: [(&[u8], &[u8]); N] = [(&[], &[]); N];
  let mut cached = 0usize;
  let mut bytes = 0usize;
  let mut count = 0usize;
  for (name, value) in fields.clone() {
    let name_bytes = name.as_bytes();
    bytes = bytes
      .saturating_add(name_bytes.len())
      .saturating_add(value.len());
    if let Some(slot) = pairs.get_mut(cached) {
      *slot = (name_bytes, value);
      cached = cached.saturating_add(1);
    }
    count = count.saturating_add(1);
  }
  let mut builder = HeadBuilder::new(version).with_capacity(bytes, count);
  let code = status.code();
  let hundreds = u8::try_from(code.checked_div(100).unwrap_or(0)).unwrap_or(0);
  let tens = u8::try_from(
    code
      .checked_div(10)
      .and_then(|v| v.checked_rem(10))
      .unwrap_or(0),
  )
  .unwrap_or(0);
  let ones = u8::try_from(code.checked_rem(10).unwrap_or(0)).unwrap_or(0);
  let status_buf = [
    b'0'.wrapping_add(hundreds),
    b'0'.wrapping_add(tens),
    b'0'.wrapping_add(ones),
  ];
  builder.status(&status_buf);
  if cached == count {
    for &(name, value) in pairs.get(..cached).unwrap_or_default() {
      builder.field(name, value, false);
    }
  } else {
    for (name, value) in fields {
      builder.field(name.as_bytes(), value, false);
    }
  }
  builder.take_response().map_err(|err| match err.kind() {
    InvalidRequestKind::NoMemory => ErrorKind::Refused(Limit::Head),
    _ => ErrorKind::Protocol,
  })
}
