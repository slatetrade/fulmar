use core::fmt;
use std::vec::Vec;

use crate::{EncodeError, ErrorCode, Id, JsonCodec, RpcMethod, escape};

const fn is_json_whitespace(byte: u8) -> bool {
  matches!(byte, b' ' | b'\t' | b'\n' | b'\r')
}

fn trim_json_whitespace(mut bytes: &[u8]) -> &[u8] {
  while let Some((&first, rest)) = bytes.split_first() {
    if is_json_whitespace(first) {
      bytes = rest;
    } else {
      break;
    }
  }
  while let Some((&last, rest)) = bytes.split_last() {
    if is_json_whitespace(last) {
      bytes = rest;
    } else {
      break;
    }
  }
  bytes
}

pub(crate) fn encode_envelope<M: RpcMethod, C: JsonCodec>(
  id: Option<u64>,
  params: &M::Params,
  out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
  let entry_len = out.len();
  out.extend_from_slice(br#"{"jsonrpc":"2.0""#);
  if let Some(id) = id {
    out.extend_from_slice(br#","id":"#);
    escape::write_u64(out, id);
  }
  out.extend_from_slice(br#","method":"#);
  escape::write_json_str(out, M::METHOD);

  let before_params_key = out.len();
  out.extend_from_slice(br#","params":"#);
  let params_start = out.len();

  if let Err(err) = C::encode(params, out) {
    out.truncate(entry_len);
    return Err(EncodeError::Codec(err));
  }

  let appended = out.get(params_start..).unwrap_or(&[]);
  match trim_json_whitespace(appended) {
    b"null" => {
      out.truncate(before_params_key);
    }
    [b'[' | b'{', ..] => {}
    _ => {
      out.truncate(entry_len);
      return Err(EncodeError::ParamsNotStructured);
    }
  }

  out.push(b'}');
  Ok(())
}

/// Encodes a JSON-RPC 2.0 request object for method `M` into `out`.
///
/// If `params` serializes to JSON `null`, the `params` member is omitted. If
/// `params` serializes to anything other than a JSON array, object, or `null`,
/// or if payload encoding fails, `out` is truncated back to its length on
/// entry before returning an error.
///
/// Outbound encoding imposes no nesting depth bound and recurses as deep as
/// the `params` value the caller built; peer-originated values are bounded at
/// decode.
pub fn encode_call<M: RpcMethod, C: JsonCodec>(
  id: u64,
  params: &M::Params,
  out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
  encode_envelope::<M, C>(Some(id), params, out)
}

/// Encodes a JSON-RPC 2.0 notification object for method `M` into `out`.
///
/// If `params` serializes to JSON `null`, the `params` member is omitted. On
/// non-structured parameters or codec failure, `out` is truncated back to its
/// length on entry.
///
/// Outbound encoding imposes no nesting depth bound and recurses as deep as
/// the `params` value the caller built; peer-originated values are bounded at
/// decode.
pub fn encode_notification<M: RpcMethod, C: JsonCodec>(
  params: &M::Params,
  out: &mut Vec<u8>,
) -> Result<(), EncodeError> {
  encode_envelope::<M, C>(None, params, out)
}

fn write_id(id: &Id<'_>, out: &mut Vec<u8>) {
  match id {
    Id::Null => out.extend_from_slice(b"null"),
    Id::Number(num) => out.extend_from_slice(num.as_bytes()),
    Id::Str(raw) => {
      out.push(b'"');
      out.extend_from_slice(raw.as_bytes());
      out.push(b'"');
    }
  }
}

/// Encodes a JSON-RPC 2.0 error response object echoing `id` into `out`.
///
/// v1 never answers an inbound server `Message::Request` automatically; call
/// this helper (for example with [`ErrorCode::METHOD_NOT_FOUND`], `-32601`)
/// when an endpoint explicitly replies to a peer request.
pub fn encode_error_response(id: &Id<'_>, code: ErrorCode, message: &str, out: &mut Vec<u8>) {
  out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
  write_id(id, out);
  out.extend_from_slice(br#","error":{"code":"#);
  escape::write_i64(out, code.get());
  out.extend_from_slice(br#","message":"#);
  escape::write_json_str(out, message);
  out.extend_from_slice(b"}}");
}

/// Begins a JSON-RPC 2.0 success response echoing `id`, behind what `out` holds already.
///
/// # Examples
///
/// Writing a result that is already a [`RawJson`](crate::RawJson):
///
/// ```
/// use jsonrpc_proto::{Inbound, Limits, Message, Outcome, begin_success_response, classify};
///
/// let reply = br#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#;
/// let Inbound::Single(Message::Response {
///   id,
///   outcome: Outcome::Result(raw),
/// }) = classify(reply, &Limits::new()).unwrap()
/// else {
///   panic!("expected a result response");
/// };
/// let mut out = Vec::new();
/// let mut resp = begin_success_response(&id, &mut out);
/// resp.buffer().extend_from_slice(raw.as_bytes());
/// resp.finish();
/// assert_eq!(out, reply);
/// ```
///
/// Writing a result with a serializer into the buffer:
///
/// ```
/// use jsonrpc_proto::{Id, JsonCodec, SerdeJson, begin_success_response};
///
/// let mut out = Vec::new();
/// let mut resp = begin_success_response(&Id::Null, &mut out);
/// SerdeJson::encode(&42u32, resp.buffer()).unwrap();
/// resp.finish();
/// assert_eq!(out, br#"{"jsonrpc":"2.0","id":null,"result":42}"#);
/// ```
pub fn begin_success_response<'a>(id: &Id<'_>, out: &'a mut Vec<u8>) -> SuccessResponse<'a> {
  let rollback_len = out.len();
  out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
  write_id(id, out);
  out.extend_from_slice(br#","result":"#);
  let result_start = out.len();
  SuccessResponse {
    out,
    rollback_len,
    result_start,
  }
}

/// A success response that is being written.
///
/// Append the result to [`buffer`](Self::buffer) as one JSON value, and close the response with
/// [`finish`](Self::finish). The value is not checked. **Dropped before that, it truncates the
/// buffer back to its length at the beginning,** so an encoder that fails, and a future that is
/// cancelled while it waits for a value, leave no half response behind.
#[must_use = "a response that is dropped without `finish` is taken back"]
pub struct SuccessResponse<'a> {
  out: &'a mut Vec<u8>,
  rollback_len: usize,
  result_start: usize,
}

impl fmt::Debug for SuccessResponse<'_> {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SuccessResponse")
      .field("written", &self.out.len().saturating_sub(self.result_start))
      .finish_non_exhaustive()
  }
}

impl SuccessResponse<'_> {
  /// Where the result is appended. Do nothing else to it.
  pub fn buffer(&mut self) -> &mut Vec<u8> {
    self.out
  }

  /// Closes the response. A result that is empty, or whitespace alone, is written as `null`,
  /// because a success response must have the member.
  pub fn finish(mut self) {
    let appended = self.out.get(self.result_start..).unwrap_or(&[]);
    if trim_json_whitespace(appended).is_empty() {
      self.out.truncate(self.result_start);
      self.out.extend_from_slice(b"null");
    }
    self.out.push(b'}');
    self.rollback_len = self.out.len();
  }
}

impl Drop for SuccessResponse<'_> {
  fn drop(&mut self) {
    self.out.truncate(self.rollback_len);
  }
}
