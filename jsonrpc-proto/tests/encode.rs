#![cfg(any(feature = "std", feature = "alloc"))]

#[macro_use]
mod common;

use jsonrpc_proto::{
  EncodeError, ErrorCode, Inbound, JsonCodec, Limits, Message, RpcMethod, classify, encode_call,
  encode_error_response, encode_notification,
};
use serde::{Serialize, Serializer, ser::Error as _};

struct EscapedMethod;

impl RpcMethod for EscapedMethod {
  const METHOD: &'static str = "a\"b\\c\u{0001}";
  type Params = [u8; 1];
  type Output = ();
}

fn call_bytes_exact<C: JsonCodec>() {
  let mut out = Vec::new();
  encode_call::<EscapedMethod, C>(7, &[1], &mut out).expect("structured params encode");
  assert_eq!(
    out,
    br#"{"jsonrpc":"2.0","id":7,"method":"a\"b\\c\u0001","params":[1]}"#
  );
}

both_codecs!(call_bytes_exact);

struct UnitMethod;

impl RpcMethod for UnitMethod {
  const METHOD: &'static str = "m";
  type Params = ();
  type Output = ();
}

fn unit_params_omit_the_member<C: JsonCodec>() {
  let mut out = Vec::new();
  encode_call::<UnitMethod, C>(1, &(), &mut out).expect("unit params encode");
  assert_eq!(out, br#"{"jsonrpc":"2.0","id":1,"method":"m"}"#);
}

both_codecs!(unit_params_omit_the_member);

struct ScalarMethod;

impl RpcMethod for ScalarMethod {
  const METHOD: &'static str = "m";
  type Params = u8;
  type Output = ();
}

fn scalar_params_refused_and_out_restored<C: JsonCodec>() {
  let mut out = b"prefix".to_vec();
  let err = encode_call::<ScalarMethod, C>(1, &5u8, &mut out).unwrap_err();
  assert_eq!(err, EncodeError::ParamsNotStructured);
  assert_eq!(out, b"prefix");

  let err_notif = encode_notification::<ScalarMethod, C>(&5u8, &mut out).unwrap_err();
  assert_eq!(err_notif, EncodeError::ParamsNotStructured);
  assert_eq!(out, b"prefix");
}

both_codecs!(scalar_params_refused_and_out_restored);

struct FailingParams;

impl Serialize for FailingParams {
  fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
    Err(S::Error::custom("PEER-SECRET"))
  }
}

struct FailingMethod;

impl RpcMethod for FailingMethod {
  const METHOD: &'static str = "fail";
  type Params = FailingParams;
  type Output = ();
}

fn codec_error_restores_out<C: JsonCodec>() {
  let mut out = b"prefix".to_vec();
  let err = encode_call::<FailingMethod, C>(1, &FailingParams, &mut out).unwrap_err();
  assert!(matches!(err, EncodeError::Codec(_)));
  assert_eq!(out, b"prefix");

  let err_notif = encode_notification::<FailingMethod, C>(&FailingParams, &mut out).unwrap_err();
  assert!(matches!(err_notif, EncodeError::Codec(_)));
  assert_eq!(out, b"prefix");
}

both_codecs!(codec_error_restores_out);

#[derive(Serialize)]
struct SubtractParams {
  subtrahend: i32,
  minuend: i32,
}

struct SubtractMethod;

impl RpcMethod for SubtractMethod {
  const METHOD: &'static str = "subtract";
  type Params = SubtractParams;
  type Output = i32;
}

fn notification_bytes_exact<C: JsonCodec>() {
  let mut out = Vec::new();
  encode_notification::<SubtractMethod, C>(
    &SubtractParams {
      subtrahend: 23,
      minuend: 42,
    },
    &mut out,
  )
  .expect("structured notification params encode");
  assert_eq!(
    out,
    br#"{"jsonrpc":"2.0","method":"subtract","params":{"subtrahend":23,"minuend":42}}"#
  );

  out.clear();
  encode_notification::<UnitMethod, C>(&(), &mut out).expect("unit notification omits params");
  assert_eq!(out, br#"{"jsonrpc":"2.0","method":"m"}"#);
}

both_codecs!(notification_bytes_exact);

#[test]
fn error_response_echoes_each_id_kind() {
  for (raw_req, expected_resp) in [
    (
      br#"{"jsonrpc":"2.0","id":null,"method":"m"}"#.as_slice(),
      br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32601,"message":"x\ty"}}"#.as_slice(),
    ),
    (
      br#"{"jsonrpc":"2.0","id":1.0,"method":"m"}"#.as_slice(),
      br#"{"jsonrpc":"2.0","id":1.0,"error":{"code":-32601,"message":"x\ty"}}"#.as_slice(),
    ),
    (
      br#"{"jsonrpc":"2.0","id":"a\/b","method":"m"}"#.as_slice(),
      br#"{"jsonrpc":"2.0","id":"a\/b","error":{"code":-32601,"message":"x\ty"}}"#.as_slice(),
    ),
  ] {
    let id = match classify(raw_req, &Limits::new()).expect("valid request") {
      Inbound::Single(Message::Request { id, .. }) => id,
      other => panic!("unexpected classification: {other:?}"),
    };
    let mut out = Vec::new();
    encode_error_response(&id, ErrorCode::METHOD_NOT_FOUND, "x\ty", &mut out);
    assert_eq!(out, expected_resp);
  }
}

fn u64_max_id<C: JsonCodec>() {
  let mut out = Vec::new();
  encode_call::<UnitMethod, C>(u64::MAX, &(), &mut out).expect("u64::MAX call encodes");
  assert_eq!(
    out,
    br#"{"jsonrpc":"2.0","id":18446744073709551615,"method":"m"}"#
  );
}

both_codecs!(u64_max_id);

#[test]
fn control_bytes_exact() {
  let mut out = Vec::new();
  let msg = "\x08\x0c\n\r\x1f\x7f/\u{00e9}";
  encode_error_response(
    &jsonrpc_proto::Id::Null,
    ErrorCode::new(i64::MIN),
    msg,
    &mut out,
  );

  let mut expected = Vec::from(
    br#"{"jsonrpc":"2.0","id":null,"error":{"code":-9223372036854775808,"message":"\b\f\n\r\u001f"#
      .as_slice(),
  );
  expected.push(0x7F);
  expected.push(b'/');
  expected.extend_from_slice("\u{00e9}".as_bytes());
  expected.extend_from_slice(br#""}}"#);
  assert_eq!(out, expected);
}
