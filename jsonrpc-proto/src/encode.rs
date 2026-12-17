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

/// Encodes a JSON-RPC 2.0 error response object echoing `id` into `out`.
///
/// v1 never answers an inbound server `Message::Request` automatically; call
/// this helper (for example with [`ErrorCode::METHOD_NOT_FOUND`], `-32601`)
/// when an endpoint explicitly replies to a peer request.
pub fn encode_error_response(id: &Id<'_>, code: ErrorCode, message: &str, out: &mut Vec<u8>) {
  out.extend_from_slice(br#"{"jsonrpc":"2.0","id":"#);
  match id {
    Id::Null => out.extend_from_slice(b"null"),
    Id::Number(num) => out.extend_from_slice(num.as_bytes()),
    Id::Str(raw) => {
      out.push(b'"');
      out.extend_from_slice(raw.as_bytes());
      out.push(b'"');
    }
  }
  out.extend_from_slice(br#","error":{"code":"#);
  escape::write_i64(out, code.get());
  out.extend_from_slice(br#","message":"#);
  escape::write_json_str(out, message);
  out.extend_from_slice(b"}}");
}
