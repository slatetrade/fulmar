//! Outbound HTTP/3 header adaptation and inbound `HeadBuilder` decoding.

use crate::engine::types::{BodyRule, InvalidHead, RequestSettings};
use fulmar_proto::{
  BodyLength, Fields, HeadBuilder, InvalidRequestKind, Method, RequestHead, ResponseHead,
  StatusCode,
};
use h3_proto::{HeaderField, HeaderSet, Headers};
use http_semantics::{
  forwarding::{MessageSide, is_connection_specific},
  priority::{MAX_ENCODED_LEN, Priority, PriorityOverride},
};

/// Result of decoding an inbound field section into `HeadBuilder`.
pub(crate) enum DecodeHeadError {
  TooLarge,
  BadHead(InvalidRequestKind),
}

/// Validates an outbound client [`RequestHead`] before it is queued or encoded.
///
/// Returns `Ok(host_override)` where `Some(host)` is the single valid `host` header value that
/// takes the place of `:authority` on the wire.
pub(crate) fn validate_request_head(head: &RequestHead) -> Result<Option<&[u8]>, InvalidHead> {
  if head.protocol().is_some() && head.method() != &Method::CONNECT {
    return Err(InvalidHead::Protocol);
  }
  let plain_connect = head.method() == &Method::CONNECT && head.protocol().is_none();
  let mut host_value: Option<&[u8]> = None;

  for field in head.fields().iter() {
    let name = field.name();
    if name.eq_ignore_ascii_case("content-length")
      || name.eq_ignore_ascii_case("transfer-encoding")
      || name.eq_ignore_ascii_case("expect")
      || name.eq_ignore_ascii_case("upgrade")
    {
      return Err(InvalidHead::Reserved);
    }
    if name.eq_ignore_ascii_case("host") {
      if plain_connect || host_value.is_some() || field.value().is_empty() {
        return Err(InvalidHead::Host);
      }
      host_value = Some(field.value());
    }
  }
  if host_value.is_none() && head.authority().is_empty() {
    return Err(InvalidHead::Host);
  }
  Ok(host_value)
}

/// Formats an unsigned 64-bit decimal integer into a stack buffer.
fn format_u64(mut value: u64, buf: &mut [u8; 20]) -> &[u8] {
  let mut pos = buf.len();
  loop {
    pos = pos.saturating_sub(1);
    let digit = value.checked_rem(10).unwrap_or(0) as u8;
    if let Some(slot) = buf.get_mut(pos) {
      *slot = b'0'.saturating_add(digit);
    }
    value = value.checked_div(10).unwrap_or(0);
    if value == 0 {
      break;
    }
  }
  buf.get(pos..).unwrap_or(b"0")
}

/// Formats a 3-digit HTTP status code into a stack buffer.
fn format_status(status: StatusCode) -> [u8; 3] {
  let code = status.code();
  let d0 = code
    .checked_div(100)
    .and_then(|v| v.checked_rem(10))
    .unwrap_or(0) as u8;
  let d1 = code
    .checked_div(10)
    .and_then(|v| v.checked_rem(10))
    .unwrap_or(0) as u8;
  let d2 = code.checked_rem(10).unwrap_or(0) as u8;
  [
    b'0'.saturating_add(d0),
    b'0'.saturating_add(d1),
    b'0'.saturating_add(d2),
  ]
}

fn collect_connection_values(fields: &Fields) -> Vec<&[u8]> {
  let mut out = Vec::new();
  for field in fields.iter() {
    if field.name().eq_ignore_ascii_case("connection") {
      out.push(field.value());
    }
  }
  out
}

/// Outbound client request headers adapter implementing [`h3_proto::Headers`].
pub(crate) struct RequestHeaders<'a> {
  head: &'a RequestHead,
  host_override: Option<&'a [u8]>,
  length: BodyLength,
  end: bool,
  settings: &'a RequestSettings,
}

impl<'a> RequestHeaders<'a> {
  pub(crate) const fn new(
    head: &'a RequestHead,
    host_override: Option<&'a [u8]>,
    length: BodyLength,
    end: bool,
    settings: &'a RequestSettings,
  ) -> Self {
    Self {
      head,
      host_override,
      length,
      end,
      settings,
    }
  }
}

impl Headers for RequestHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h3_proto::Error> {
    let method = self.head.method();
    let protocol = self.head.protocol();
    let plain_connect = method == &Method::CONNECT && protocol.is_none();
    let authority = self
      .host_override
      .unwrap_or_else(|| self.head.authority().as_bytes());

    f(HeaderField::new(":method", method.as_str().as_bytes()));
    if plain_connect {
      f(HeaderField::new(":authority", authority));
    } else {
      f(HeaderField::new(
        ":scheme",
        self.head.scheme().as_str().as_bytes(),
      ));
      f(HeaderField::new(":authority", authority));
      f(HeaderField::new(
        ":path",
        self.head.path_and_query().as_bytes(),
      ));
      if let Some(proto) = protocol {
        f(HeaderField::new(":protocol", proto.as_bytes()));
      }
    }

    let emit_cl = match self.length {
      BodyLength::Exact(n) if n > 0 => Some(n),
      BodyLength::Exact(0)
        if method == &Method::POST || method == &Method::PUT || method == &Method::PATCH =>
      {
        Some(0)
      }
      _ => None,
    };
    if let Some(n) = emit_cl {
      let mut cl_buf = [0u8; 20];
      f(HeaderField::new(
        "content-length",
        format_u64(n, &mut cl_buf),
      ));
    }

    if self.settings.expects_continue()
      && !self.end
      && self.length != BodyLength::Exact(0)
      && method != &Method::CONNECT
    {
      f(HeaderField::new("expect", b"100-continue"));
    }

    let conn_vals = collect_connection_values(self.head.fields());
    let mut has_priority = false;
    for field in self.head.fields().iter() {
      let name = field.name();
      if name.eq_ignore_ascii_case("host") {
        continue;
      }
      if is_connection_specific(
        MessageSide::Request,
        name,
        field.value(),
        conn_vals.iter().copied(),
      ) {
        continue;
      }
      if name.eq_ignore_ascii_case("priority") {
        has_priority = true;
      }
      f(HeaderField::with_never_index(
        name,
        field.value(),
        field.is_sensitive(),
      ));
    }

    if !has_priority && let Some(priority) = self.settings.priority() {
      let mut pbuf = [0u8; MAX_ENCODED_LEN];
      if let Ok(len) = priority.format_into(&mut pbuf)
        && let Some(encoded) = pbuf.get(..len)
      {
        f(HeaderField::new("priority", encoded));
      }
    }

    Ok(())
  }
}

/// Outbound server response headers adapter implementing [`h3_proto::Headers`].
pub(crate) struct ResponseHeaders<'a> {
  head: &'a ResponseHead,
  date: Option<&'a [u8; 29]>,
  length: Option<BodyLength>,
  rule: BodyRule,
  keep_caller_cl: bool,
}

impl<'a> ResponseHeaders<'a> {
  pub(crate) const fn new(
    head: &'a ResponseHead,
    date: Option<&'a [u8; 29]>,
    length: Option<BodyLength>,
    rule: BodyRule,
    keep_caller_cl: bool,
  ) -> Self {
    Self {
      head,
      date,
      length,
      rule,
      keep_caller_cl,
    }
  }
}

impl Headers for ResponseHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h3_proto::Error> {
    let status = format_status(self.head.status());
    f(HeaderField::new(":status", &status));

    let fields = self.head.fields();
    let has_date = fields
      .iter()
      .any(|field| field.name().eq_ignore_ascii_case("date"));
    if !has_date && let Some(date) = self.date {
      f(HeaderField::new("date", date.as_slice()));
    }

    if self.rule == BodyRule::Send
      && let Some(BodyLength::Exact(n)) = self.length
    {
      let mut cl_buf = [0u8; 20];
      f(HeaderField::new(
        "content-length",
        format_u64(n, &mut cl_buf),
      ));
    }

    let conn_vals = collect_connection_values(fields);
    for field in fields.iter() {
      let name = field.name();
      if is_connection_specific(
        MessageSide::Response,
        name,
        field.value(),
        conn_vals.iter().copied(),
      ) {
        continue;
      }
      if !self.keep_caller_cl && name.eq_ignore_ascii_case("content-length") {
        continue;
      }
      f(HeaderField::with_never_index(
        name,
        field.value(),
        field.is_sensitive(),
      ));
    }

    Ok(())
  }
}

/// Outbound trailers adapter implementing [`h3_proto::Headers`].
pub(crate) struct TrailerHeaders<'a> {
  side: MessageSide,
  fields: &'a Fields,
}

impl<'a> TrailerHeaders<'a> {
  pub(crate) const fn new(side: MessageSide, fields: &'a Fields) -> Self {
    Self { side, fields }
  }
}

impl Headers for TrailerHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h3_proto::Error> {
    let conn_vals = collect_connection_values(self.fields);
    for field in self.fields.iter() {
      let name = field.name();
      if is_connection_specific(self.side, name, field.value(), conn_vals.iter().copied()) {
        continue;
      }
      f(HeaderField::with_never_index(
        name,
        field.value(),
        field.is_sensitive(),
      ));
    }
    Ok(())
  }
}

/// Engine-synthesized error response (`400`, `431`, `501`) with optional `date` and
/// `content-length: 0`.
pub(crate) struct AutoResponseHeaders<'a> {
  status: StatusCode,
  date: Option<&'a [u8; 29]>,
}

impl<'a> AutoResponseHeaders<'a> {
  pub(crate) const fn new(status: StatusCode, date: Option<&'a [u8; 29]>) -> Self {
    Self { status, date }
  }
}

impl Headers for AutoResponseHeaders<'_> {
  fn for_each(&self, f: &mut dyn FnMut(HeaderField<'_>)) -> Result<(), h3_proto::Error> {
    let status = format_status(self.status);
    f(HeaderField::new(":status", &status));
    if let Some(date) = self.date {
      f(HeaderField::new("date", date.as_slice()));
    }
    f(HeaderField::new("content-length", b"0"));
    Ok(())
  }
}

/// Decodes an inbound server request field section into a [`RequestHead`].
///
/// Also reports whether the request carried `expect: 100-continue` and whether it carried any
/// parseable `priority` field override.
pub(crate) fn decode_request_head(
  builder: &mut HeadBuilder,
  mut lines: HeaderSet<'_>,
  max_fields: usize,
  max_head_bytes: usize,
) -> Result<(RequestHead, bool, Option<PriorityOverride>), DecodeHeadError> {
  builder.clear();
  let mut field_count: usize = 0;
  let mut total_bytes: usize = 0;
  let mut has_authority = false;
  let mut has_scheme = false;
  let mut has_protocol = false;
  let mut is_connect = false;
  let mut first_host: Option<Vec<u8>> = None;
  let mut expects_continue = false;
  let mut prio_override: Option<PriorityOverride> = None;

  while let Some(pair) = lines.next().map_err(|_| DecodeHeadError::TooLarge)? {
    let name = pair.name();
    let value = pair.value();
    total_bytes = total_bytes
      .saturating_add(name.len())
      .saturating_add(value.len());
    if total_bytes > max_head_bytes {
      return Err(DecodeHeadError::TooLarge);
    }

    if name.starts_with(':') {
      match name {
        ":method" => {
          if value == b"CONNECT" {
            is_connect = true;
          }
          builder.method(value);
        }
        ":scheme" => {
          has_scheme = true;
          builder.scheme(value);
        }
        ":authority" => {
          has_authority = true;
          builder.authority(value);
        }
        ":path" => builder.path(value),
        ":protocol" => {
          has_protocol = true;
          builder.protocol(value);
        }
        _ => {}
      }
    } else {
      field_count = field_count.saturating_add(1);
      if field_count > max_fields {
        return Err(DecodeHeadError::TooLarge);
      }
      if !has_authority && first_host.is_none() && name.eq_ignore_ascii_case("host") {
        first_host = Some(value.to_vec());
      }
      if name.eq_ignore_ascii_case("expect") && value.eq_ignore_ascii_case(b"100-continue") {
        expects_continue = true;
      }
      if name.eq_ignore_ascii_case("priority")
        && let Ok(parsed) = PriorityOverride::parse(value)
      {
        prio_override = Some(merge_override(prio_override, parsed));
      }
      builder.field(name.as_bytes(), value, pair.never_index());
    }
  }

  if !has_authority && let Some(host) = first_host {
    builder.authority(&host);
  }
  if is_connect && !has_protocol && !has_scheme {
    builder.scheme(b"https");
  }

  let head = builder
    .take_request()
    .map_err(|err| DecodeHeadError::BadHead(err.kind()))?;
  Ok((head, expects_continue, prio_override))
}

/// Decodes an inbound client response field section into a [`ResponseHead`].
pub(crate) fn decode_response_head(
  builder: &mut HeadBuilder,
  mut lines: HeaderSet<'_>,
  max_fields: usize,
  max_head_bytes: usize,
) -> Result<ResponseHead, DecodeHeadError> {
  builder.clear();
  let mut field_count: usize = 0;
  let mut total_bytes: usize = 0;

  while let Some(pair) = lines.next().map_err(|_| DecodeHeadError::TooLarge)? {
    let name = pair.name();
    let value = pair.value();
    total_bytes = total_bytes
      .saturating_add(name.len())
      .saturating_add(value.len());
    if total_bytes > max_head_bytes {
      return Err(DecodeHeadError::TooLarge);
    }

    if name == ":status" {
      builder.status(value);
    } else if !name.starts_with(':') {
      field_count = field_count.saturating_add(1);
      if field_count > max_fields {
        return Err(DecodeHeadError::TooLarge);
      }
      builder.field(name.as_bytes(), value, pair.never_index());
    }
  }

  builder
    .take_response()
    .map_err(|err| DecodeHeadError::BadHead(err.kind()))
}

/// Decodes an inbound trailers field section into [`Fields`].
pub(crate) fn decode_trailers(
  builder: &mut HeadBuilder,
  mut lines: HeaderSet<'_>,
  max_fields: usize,
  max_head_bytes: usize,
) -> Result<Fields, DecodeHeadError> {
  builder.clear();
  let mut field_count: usize = 0;
  let mut total_bytes: usize = 0;

  while let Some(pair) = lines.next().map_err(|_| DecodeHeadError::TooLarge)? {
    let name = pair.name();
    let value = pair.value();
    total_bytes = total_bytes
      .saturating_add(name.len())
      .saturating_add(value.len());
    if total_bytes > max_head_bytes {
      return Err(DecodeHeadError::TooLarge);
    }
    field_count = field_count.saturating_add(1);
    if field_count > max_fields.saturating_add(1_000) {
      return Err(DecodeHeadError::TooLarge);
    }
    builder.field(name.as_bytes(), value, pair.never_index());
  }

  builder
    .take_fields()
    .map_err(|err| DecodeHeadError::BadHead(err.kind()))
}

/// Merges two [`PriorityOverride`] values, letting `later` override whichever parameters it sets.
pub(crate) fn merge_override(
  base: Option<PriorityOverride>,
  later: PriorityOverride,
) -> PriorityOverride {
  let base = base.unwrap_or(PriorityOverride::EMPTY);
  let urgency = later.urgency().or_else(|| base.urgency());
  let incremental = later.incremental().or_else(|| base.incremental());
  PriorityOverride::new(urgency, incremental).unwrap_or(PriorityOverride::EMPTY)
}

/// Applies an optional [`PriorityOverride`] on top of a base [`Priority`].
pub(crate) fn apply_override(base: Priority, over: PriorityOverride) -> Priority {
  let urgency = over.urgency().unwrap_or_else(|| base.urgency());
  let incremental = over.incremental().unwrap_or_else(|| base.incremental());
  Priority::new(urgency, incremental).unwrap_or(base)
}

/// Extracts response-head `priority` overrides (RFC 9218 §8) from an outbound [`ResponseHead`].
pub(crate) fn response_priority_override(head: &ResponseHead) -> Option<PriorityOverride> {
  let mut acc: Option<PriorityOverride> = None;
  for field in head.fields().iter() {
    if field.name().eq_ignore_ascii_case("priority")
      && let Ok(parsed) = PriorityOverride::parse(field.value())
    {
      acc = Some(merge_override(acc, parsed));
    }
  }
  acc
}
