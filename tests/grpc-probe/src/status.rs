//! `grpc-status` and percent-encoded `grpc-message` handling.

use fulmar_proto::Fields;

/// gRPC canonical status codes used by the probe.
pub const OK: u32 = 0;
pub const CANCELLED: u32 = 1;
pub const UNKNOWN: u32 = 2;
pub const INVALID_ARGUMENT: u32 = 3;
pub const DEADLINE_EXCEEDED: u32 = 4;
pub const PERMISSION_DENIED: u32 = 7;
pub const UNIMPLEMENTED: u32 = 12;
pub const INTERNAL: u32 = 13;

/// Parsed gRPC status code and decoded UTF-8 message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrpcStatus {
  /// Numeric `grpc-status` code.
  pub code: u32,
  /// Decoded `grpc-message` (empty when omitted).
  pub message: String,
}

impl GrpcStatus {
  /// Creates an `OK` (0) status with an empty message.
  pub const fn ok() -> Self {
    Self {
      code: OK,
      message: String::new(),
    }
  }

  /// Creates a status with `code` and `message`.
  pub fn new(code: u32, message: impl Into<String>) -> Self {
    Self {
      code,
      message: message.into(),
    }
  }
}

/// Percent-encodes `message` for the `grpc-message` header field.
///
/// Printable ASCII bytes outside `%` remain literal except leading or trailing spaces, which
/// are encoded as `%20` so HTTP field-value whitespace validation accepts the value.
pub fn percent_encode(message: &str) -> String {
  const HEX: &[u8; 16] = b"0123456789ABCDEF";
  let bytes = message.as_bytes();
  let last = bytes.len().saturating_sub(1);
  let mut out = String::with_capacity(bytes.len());
  for (idx, &byte) in bytes.iter().enumerate() {
    let boundary_space = byte == b' ' && (idx == 0 || idx == last);
    let safe = (0x20..=0x7E).contains(&byte) && byte != b'%' && !boundary_space;
    if safe {
      out.push(byte as char);
    } else {
      out.push('%');
      out.push(HEX[(byte >> 4) as usize] as char);
      out.push(HEX[(byte & 0x0F) as usize] as char);
    }
  }
  out
}

/// Percent-decodes a raw `grpc-message` field value into UTF-8.
pub fn percent_decode(raw: &[u8]) -> String {
  let mut out = Vec::with_capacity(raw.len());
  let mut i = 0usize;
  while i < raw.len() {
    if raw[i] == b'%'
      && i + 2 < raw.len()
      && let (Some(hi), Some(lo)) = (hex_nibble(raw[i + 1]), hex_nibble(raw[i + 2]))
    {
      out.push((hi << 4) | lo);
      i += 3;
      continue;
    }
    out.push(raw[i]);
    i += 1;
  }
  String::from_utf8_lossy(&out).into_owned()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
  match byte {
    b'0'..=b'9' => Some(byte - b'0'),
    b'A'..=b'F' => Some(byte - b'A' + 10),
    b'a'..=b'f' => Some(byte - b'a' + 10),
    _ => None,
  }
}

/// Extracts `grpc-status` and optional `grpc-message`, checking `trailers` first and falling
/// back to `head` when there are no trailers (a Trailers-Only response).
pub fn extract_status(head: &Fields, trailers: Option<&Fields>) -> Result<GrpcStatus, String> {
  if let Some(tr) = trailers
    && let Some(status) = parse_from_fields(tr)?
  {
    return Ok(status);
  }
  if let Some(status) = parse_from_fields(head)? {
    return Ok(status);
  }
  Err("missing grpc-status in trailers and response head".to_owned())
}

fn parse_from_fields(fields: &Fields) -> Result<Option<GrpcStatus>, String> {
  let Some(raw_code) = fields.get("grpc-status") else {
    return Ok(None);
  };
  let code_str =
    std::str::from_utf8(raw_code).map_err(|_| "grpc-status is not valid UTF-8".to_owned())?;
  let code = code_str
    .parse::<u32>()
    .map_err(|_| format!("invalid grpc-status value: {code_str}"))?;
  let message = fields
    .get("grpc-message")
    .map(percent_decode)
    .unwrap_or_default();
  Ok(Some(GrpcStatus { code, message }))
}

/// Appends `grpc-status` (and percent-encoded `grpc-message` when non-empty) to `fields`.
pub fn append_status(fields: &mut Fields, status: &GrpcStatus) -> Result<(), String> {
  fields
    .append("grpc-status", status.code.to_string())
    .map_err(|err| format!("append grpc-status: {err}"))?;
  if !status.message.is_empty() {
    fields
      .append("grpc-message", percent_encode(&status.message))
      .map_err(|err| format!("append grpc-message: {err}"))?;
  }
  Ok(())
}
