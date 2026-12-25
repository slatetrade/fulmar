//! Request head validation, repeatable `h2-proto::Headers` adapters for requests and trailers,
//! and inbound field feeding into `HeadBuilder`.

use crate::engine::types::InvalidHead;
use fulmar_proto::{BodyLength, Fields, HeadBuilder, Method, RequestHead};
use h2_proto::{Error as H2ProtoError, HeaderField, Headers};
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
    if self.expects_continue && !self.end {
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

/// Feeds one decoded HPACK [`HeaderField`] into `builder`.
pub(crate) fn feed_header_field<A: Allocator>(
  builder: &mut HeadBuilder<A>,
  field: HeaderField<'_>,
) {
  let name = field.name();
  let value = field.value();
  match name {
    b":status" => builder.status(value),
    b":method" => builder.method(value),
    b":scheme" => builder.scheme(value),
    b":authority" => builder.authority(value),
    b":path" => builder.path(value),
    b":protocol" => builder.protocol(value),
    _ => builder.field(name, value, field.never_index()),
  }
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
