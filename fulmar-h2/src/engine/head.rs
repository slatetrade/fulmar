//! Request head validation, repeatable `h2-proto::Headers` adapters for requests, responses,
//! interims, engine-generated answers, and trailers, and inbound field feeding into `HeadBuilder`.

use crate::engine::types::{BodyRule, InvalidHead};
use fulmar_proto::{
  BodyLength, Fields, HeadBuilder, Method, RequestHead, ResponseHead, StatusCode,
};
use h2_proto::{Error as H2ProtoError, HeaderField, Headers, max_head_len};
use http_semantics::{
  forwarding::{MessageSide, is_connection_specific},
  priority::{MAX_ENCODED_LEN as MAX_PRIORITY_LEN, Priority},
};
use std::alloc::Allocator;

/// Reserved fields that must be configured through dedicated APIs rather than `fields_mut`.
const RESERVED_FIELDS: [&str; 4] = ["content-length", "transfer-encoding", "expect", "upgrade"];

/// Validates a client [`RequestHead`] before it is queued or encoded.
pub(crate) fn check_request_head<A: Allocator>(head: &RequestHead<A>) -> Result<(), InvalidHead> {
  for field in head.fields().iter() {
    let name = field.name();
    if RESERVED_FIELDS
      .iter()
      .any(|known| name.eq_ignore_ascii_case(known))
    {
      return Err(InvalidHead::Reserved);
    }
  }

  let is_plain_connect = head.method() == &Method::CONNECT && head.protocol().is_none();
  let mut host_seen = false;
  for value in head.fields().get_all("host") {
    if host_seen || value.is_empty() || is_plain_connect {
      return Err(InvalidHead::Host);
    }
    host_seen = true;
  }

  if head.protocol().is_some() && head.method() != &Method::CONNECT {
    return Err(InvalidHead::Protocol);
  }

  Ok(())
}

/// Zero-allocation [`Headers`] view over a client request head and its framing metadata.
pub(crate) struct RequestHeaders<'a, A: Allocator> {
  head: &'a RequestHead<A>,
  length: BodyLength,
  end: bool,
  expects_continue: bool,
  priority: Option<Priority>,
}

impl<'a, A: Allocator> RequestHeaders<'a, A> {
  #[inline]
  pub(crate) const fn new(
    head: &'a RequestHead<A>,
    length: BodyLength,
    end: bool,
    expects_continue: bool,
    priority: Option<Priority>,
  ) -> Self {
    Self {
      head,
      length,
      end,
      expects_continue,
      priority,
    }
  }
}

impl<A: Allocator> Headers for RequestHeaders<'_, A> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), H2ProtoError> {
    let method = self.head.method();
    let is_plain_connect = method == &Method::CONNECT && self.head.protocol().is_none();
    let authority = self
      .head
      .fields()
      .get("host")
      .unwrap_or_else(|| self.head.authority().as_bytes());

    // 1. Pseudo-headers.
    f(HeaderField::new(b":method", method.as_str().as_bytes()));
    if is_plain_connect {
      f(HeaderField::new(b":authority", authority));
    } else {
      f(HeaderField::new(
        b":scheme",
        self.head.scheme().as_str().as_bytes(),
      ));
      f(HeaderField::new(b":authority", authority));
      let path = self.head.path_and_query();
      let path_bytes = if path.is_empty() {
        b"/" as &[u8]
      } else {
        path.as_bytes()
      };
      f(HeaderField::new(b":path", path_bytes));
      if let Some(protocol) = self.head.protocol() {
        f(HeaderField::new(b":protocol", protocol.as_bytes()));
      }
    }

    // 2. content-length.
    let cl = match self.length {
      BodyLength::Exact(n) if n > 0 => Some(n),
      BodyLength::Exact(0)
        if method == &Method::POST || method == &Method::PUT || method == &Method::PATCH =>
      {
        Some(0)
      }
      _ => None,
    };
    if let Some(n) = cl {
      let mut buf = [0u8; 20];
      let slice = format_u64(n, &mut buf);
      f(HeaderField::new(b"content-length", slice));
    }

    // 3. expect: 100-continue.
    if self.expects_continue
      && !self.end
      && self.length != BodyLength::Exact(0)
      && method != &Method::CONNECT
    {
      f(HeaderField::new(b"expect", b"100-continue"));
    }

    // 4. Caller's fields, filtering `host` and connection-specific lines.
    let fields = self.head.fields();
    let mut has_priority = false;
    for field in fields.iter() {
      let name = field.name();
      if name.eq_ignore_ascii_case("host") {
        continue;
      }
      if is_connection_specific(
        MessageSide::Request,
        name,
        field.value(),
        fields.get_all("connection"),
      ) {
        continue;
      }
      if name.eq_ignore_ascii_case("priority") {
        has_priority = true;
      }
      let hf = if field.is_sensitive() {
        HeaderField::never_indexed(name.as_bytes(), field.value())
      } else {
        HeaderField::new(name.as_bytes(), field.value())
      };
      f(hf);
    }

    // 5. priority, if configured in settings and absent from caller's fields.
    if !has_priority && let Some(priority) = self.priority {
      let mut buf = [0u8; MAX_PRIORITY_LEN];
      if let Ok(len) = priority.format_into(&mut buf) {
        let slice = buf.get(..len).unwrap_or_default();
        f(HeaderField::new(b"priority", slice));
      }
    }

    Ok(())
  }
}

/// Zero-allocation [`Headers`] view over a server final response head and its framing metadata.
///
/// Wire order: `:status`; `date` (when configured and absent from the application's fields);
/// `content-length` from an exact length (including `0`) when `rule == BodyRule::Send`; then the
/// application's fields with `content-length` omitted except for `HEAD` and `304` (never `204`)
/// and connection-specific fields stripped.
pub(crate) struct ResponseHeaders<'a, A: Allocator> {
  head: &'a ResponseHead<A>,
  date: Option<[u8; 29]>,
  length: BodyLength,
  rule: BodyRule,
  req_method_head: bool,
}

impl<'a, A: Allocator> ResponseHeaders<'a, A> {
  #[inline]
  pub(crate) const fn new(
    head: &'a ResponseHead<A>,
    date: Option<[u8; 29]>,
    length: BodyLength,
    rule: BodyRule,
    req_method_head: bool,
  ) -> Self {
    Self {
      head,
      date,
      length,
      rule,
      req_method_head,
    }
  }

  /// The most octets that `head` can take on the wire, whatever the encoder knows of it.
  #[inline]
  pub(crate) fn max_len(head: &ResponseHead<A>) -> usize {
    // `:status`, `date` and `content-length`, with the longest values that they can have.
    const OWN_FIELDS: usize = 3;
    const OWN_OCTETS: usize = (7 + 3) + (4 + 29) + (14 + 20);
    let fields = head.fields();
    max_head_len(
      fields.text_len().saturating_add(OWN_OCTETS),
      fields.len().saturating_add(OWN_FIELDS),
    )
  }
}

impl<A: Allocator> Headers for ResponseHeaders<'_, A> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), H2ProtoError> {
    let status = self.head.status();
    let fields = self.head.fields();

    // 1. :status.
    let status_buf = format_status(status.code());
    f(HeaderField::new(b":status", &status_buf));

    // 2. date, unless the application supplied one.
    if let Some(ref date) = self.date
      && !fields.contains("date")
    {
      f(HeaderField::new(b"date", date));
    }

    // 3. content-length from exact length (including 0) when rule is Send.
    if self.rule == BodyRule::Send
      && let BodyLength::Exact(n) = self.length
    {
      let mut buf = [0u8; 20];
      let slice = format_u64(n, &mut buf);
      f(HeaderField::new(b"content-length", slice));
    }

    // 4. Application's fields, filtering `content-length` (except HEAD and 304, never 204) and
    //    connection-specific lines.
    let keep_cl = (self.req_method_head || status == StatusCode::NOT_MODIFIED)
      && status != StatusCode::NO_CONTENT;
    for field in fields.iter() {
      let name = field.name();
      if name.eq_ignore_ascii_case("content-length") && !keep_cl {
        continue;
      }
      if is_connection_specific(
        MessageSide::Response,
        name,
        field.value(),
        fields.get_all("connection"),
      ) {
        continue;
      }
      let hf = if field.is_sensitive() {
        HeaderField::never_indexed(name.as_bytes(), field.value())
      } else {
        HeaderField::new(name.as_bytes(), field.value())
      };
      f(hf);
    }

    Ok(())
  }
}

/// Zero-allocation [`Headers`] view over an interim (`1xx`) response head.
pub(crate) struct InterimHeaders<'a, A: Allocator> {
  head: &'a ResponseHead<A>,
}

impl<'a, A: Allocator> InterimHeaders<'a, A> {
  #[inline]
  pub(crate) const fn new(head: &'a ResponseHead<A>) -> Self {
    Self { head }
  }
}

impl<A: Allocator> Headers for InterimHeaders<'_, A> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), H2ProtoError> {
    let status_buf = format_status(self.head.status().code());
    f(HeaderField::new(b":status", &status_buf));

    let fields = self.head.fields();
    for field in fields.iter() {
      let name = field.name();
      if name.eq_ignore_ascii_case("content-length") {
        continue;
      }
      if is_connection_specific(
        MessageSide::Response,
        name,
        field.value(),
        fields.get_all("connection"),
      ) {
        continue;
      }
      let hf = if field.is_sensitive() {
        HeaderField::never_indexed(name.as_bytes(), field.value())
      } else {
        HeaderField::new(name.as_bytes(), field.value())
      };
      f(hf);
    }
    Ok(())
  }
}

/// Zero-allocation [`Headers`] adapter for a deferred `100 Continue` response.
pub(crate) struct Continue100Headers;

impl Headers for Continue100Headers {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), H2ProtoError> {
    f(HeaderField::new(b":status", b"100"));
    Ok(())
  }
}

/// Zero-allocation [`Headers`] view for an engine-generated answer (`431`, `501`, or `400`):
/// `:status`, `date` (when configured), and `content-length: 0`.
pub(crate) struct AutoResponseHeaders {
  status: StatusCode,
  date: Option<[u8; 29]>,
}

impl AutoResponseHeaders {
  #[inline]
  pub(crate) const fn new(status: StatusCode, date: Option<[u8; 29]>) -> Self {
    Self { status, date }
  }
}

impl Headers for AutoResponseHeaders {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), H2ProtoError> {
    let status_buf = format_status(self.status.code());
    f(HeaderField::new(b":status", &status_buf));
    if let Some(ref date) = self.date {
      f(HeaderField::new(b"date", date));
    }
    f(HeaderField::new(b"content-length", b"0"));
    Ok(())
  }
}

/// Zero-allocation [`Headers`] view over outbound trailers, stripping connection-specific fields.
pub(crate) struct TrailerHeaders<'a, A: Allocator> {
  fields: &'a Fields<A>,
}

impl<'a, A: Allocator> TrailerHeaders<'a, A> {
  #[inline]
  pub(crate) const fn new(fields: &'a Fields<A>) -> Self {
    Self { fields }
  }
}

impl<A: Allocator> Headers for TrailerHeaders<'_, A> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), H2ProtoError> {
    for field in self.fields.iter() {
      let name = field.name();
      // `MessageSide::Response` strips `te` as well as the five RFC 9113 §8.2.2 fields and
      // anything listed in `connection`; `te` is never legal in trailers.
      if is_connection_specific(
        MessageSide::Response,
        name,
        field.value(),
        self.fields.get_all("connection"),
      ) {
        continue;
      }
      let hf = if field.is_sensitive() {
        HeaderField::never_indexed(name.as_bytes(), field.value())
      } else {
        HeaderField::new(name.as_bytes(), field.value())
      };
      f(hf);
    }
    Ok(())
  }
}

/// Byte and line counts observed while feeding one inbound header block into [`HeadBuilder`].
#[derive(Copy, Clone, Debug, Default)]
pub(crate) struct HeadSizes {
  pub(crate) target_bytes: usize,
  pub(crate) field_bytes: usize,
  pub(crate) field_count: usize,
}

/// Feeds one decoded HPACK [`HeaderField`] into `builder`.
///
/// When `is_server_request` is `true`, tracks `:scheme` and `:authority` presence and falls back
/// to `host` as the authority when `:authority` was omitted, while keeping `host` in the fields.
pub(crate) fn feed_header_field<A: Allocator>(
  builder: &mut HeadBuilder<A>,
  field: HeaderField<'_>,
  is_server_request: bool,
  saw_authority: &mut bool,
  saw_scheme: &mut bool,
  sizes: &mut HeadSizes,
) {
  let name = field.name();
  let value = field.value();
  match name {
    b":status" => builder.status(value),
    b":method" => builder.method(value),
    b":scheme" => {
      *saw_scheme = true;
      builder.scheme(value);
    }
    b":authority" => {
      *saw_authority = true;
      sizes.target_bytes = sizes.target_bytes.saturating_add(value.len());
      builder.authority(value);
    }
    b":path" => {
      sizes.target_bytes = sizes.target_bytes.saturating_add(value.len());
      builder.path(value);
    }
    b":protocol" => {
      sizes.target_bytes = sizes.target_bytes.saturating_add(value.len());
      builder.protocol(value);
    }
    _ => {
      if is_server_request && !*saw_authority && name.eq_ignore_ascii_case(b"host") {
        *saw_authority = true;
        sizes.target_bytes = sizes.target_bytes.saturating_add(value.len());
        builder.authority(value);
      }
      sizes.field_bytes = sizes
        .field_bytes
        .saturating_add(name.len())
        .saturating_add(value.len());
      sizes.field_count = sizes.field_count.saturating_add(1);
      builder.field(name, value, field.never_index());
    }
  }
}

/// Formats a 3-digit HTTP status code as ASCII decimal digits without checked-arithmetic panics.
fn format_status(code: u16) -> [u8; 3] {
  let d0 = (code
    .checked_div(100)
    .unwrap_or(0)
    .checked_rem(10)
    .unwrap_or(0) as u8)
    .wrapping_add(b'0');
  let d1 = (code
    .checked_div(10)
    .unwrap_or(0)
    .checked_rem(10)
    .unwrap_or(0) as u8)
    .wrapping_add(b'0');
  let d2 = (code.checked_rem(10).unwrap_or(0) as u8).wrapping_add(b'0');
  [d0, d1, d2]
}

/// Formats `n` in ASCII decimal into the tail of `buf` without allocation or checked division.
fn format_u64(mut n: u64, buf: &mut [u8; 20]) -> &[u8] {
  if n == 0 {
    return b"0";
  }
  let mut pos = buf.len();
  while n > 0 && pos > 0 {
    pos = pos.saturating_sub(1);
    let digit = (n.checked_rem(10).unwrap_or(0) as u8).wrapping_add(b'0');
    if let Some(slot) = buf.get_mut(pos) {
      *slot = digit;
    }
    n = n.checked_div(10).unwrap_or(0);
  }
  buf.get(pos..).unwrap_or(b"0")
}
