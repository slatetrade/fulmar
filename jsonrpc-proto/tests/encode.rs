#![cfg(any(feature = "std", feature = "alloc"))]

#[macro_use]
mod common;

use jsonrpc_proto::{
  EncodeError, ErrorCode, Id, Inbound, JsonCodec, Limits, Message, Outcome, RpcMethod,
  begin_success_response, classify, encode_call, encode_error_response, encode_notification,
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

#[test]
fn a_success_response_echoes_every_kind_of_id() {
  let result_json = br#"{"sum":42,"items":[1,true,"ok"]}"#;
  for (raw_req, expected_prefix) in [
    (
      br#"{"jsonrpc":"2.0","id":null,"method":"m"}"#.as_slice(),
      br#"{"jsonrpc":"2.0","id":null,"result":"#.as_slice(),
    ),
    (
      br#"{"jsonrpc":"2.0","id":1,"method":"m"}"#.as_slice(),
      br#"{"jsonrpc":"2.0","id":1,"result":"#.as_slice(),
    ),
    (
      br#"{"jsonrpc":"2.0","id":-7,"method":"m"}"#.as_slice(),
      br#"{"jsonrpc":"2.0","id":-7,"result":"#.as_slice(),
    ),
    (
      br#"{"jsonrpc":"2.0","id":1e3,"method":"m"}"#.as_slice(),
      br#"{"jsonrpc":"2.0","id":1e3,"result":"#.as_slice(),
    ),
    (
      br#"{"jsonrpc":"2.0","id":"a\/b\n\"c","method":"m"}"#.as_slice(),
      br#"{"jsonrpc":"2.0","id":"a\/b\n\"c","result":"#.as_slice(),
    ),
  ] {
    let id = match classify(raw_req, &Limits::new()).expect("valid request") {
      Inbound::Single(Message::Request { id, .. }) => id,
      other => panic!("unexpected classification: {other:?}"),
    };

    let mut out = Vec::new();
    let mut resp = begin_success_response(&id, &mut out);
    resp.buffer().extend_from_slice(result_json);
    resp.finish();

    let mut expected = expected_prefix.to_vec();
    expected.extend_from_slice(result_json);
    expected.push(b'}');
    assert_eq!(out, expected);

    let (echoed_id, echoed_result) = match classify(&out, &Limits::new()).expect("valid response") {
      Inbound::Single(Message::Response {
        id,
        outcome: Outcome::Result(raw),
      }) => (id, raw),
      other => panic!("unexpected response classification: {other:?}"),
    };
    match (&id, &echoed_id) {
      (Id::Null, Id::Null) => {}
      (Id::Number(a), Id::Number(b)) => assert_eq!(a.as_bytes(), b.as_bytes()),
      (Id::Str(a), Id::Str(b)) => assert_eq!(a.as_bytes(), b.as_bytes()),
      _ => panic!("echoed id variant mismatch: expected {id:?}, got {echoed_id:?}"),
    }
    assert_eq!(echoed_result.as_bytes(), result_json);
  }
}

#[test]
fn a_result_is_written_behind_what_is_there() {
  let mut out = Vec::with_capacity(128);
  out.extend_from_slice(b"existing-prefix:");
  let ptr_before = out.as_ptr();

  let mut resp = begin_success_response(&Id::Null, &mut out);
  assert_eq!(resp.buffer().as_ptr(), ptr_before);
  resp.buffer().extend_from_slice(b"\"SECRET-PAYLOAD\"");
  assert_eq!(resp.buffer().as_ptr(), ptr_before);

  let compact = format!("{resp:?}");
  let pretty = format!("{resp:#?}");
  assert!(!compact.contains("SECRET-PAYLOAD"));
  assert!(!pretty.contains("SECRET-PAYLOAD"));

  resp.finish();
  assert_eq!(out.as_ptr(), ptr_before);
  assert_eq!(
    out,
    br#"existing-prefix:{"jsonrpc":"2.0","id":null,"result":"SECRET-PAYLOAD"}"#
  );
}

#[test]
fn a_response_that_is_not_finished_leaves_nothing() {
  fn encode_failing(out: &mut Vec<u8>) -> Result<(), &'static str> {
    let mut resp = begin_success_response(&Id::Null, out);
    resp.buffer().extend_from_slice(br#"{"partial":"#);
    Err("serializer error")?;
    resp.finish();
    Ok(())
  }

  let mut out = b"keep-me:".to_vec();
  assert!(encode_failing(&mut out).is_err());
  assert_eq!(out, b"keep-me:");

  {
    let mut fut = core::pin::pin!(async {
      let mut resp = begin_success_response(&Id::Null, &mut out);
      resp.buffer().extend_from_slice(b"[1,2,");
      core::future::pending::<()>().await;
      resp.finish();
    });
    let mut cx = core::task::Context::from_waker(core::task::Waker::noop());
    assert!(core::future::Future::poll(fut.as_mut(), &mut cx).is_pending());
  }
  assert_eq!(out, b"keep-me:");

  let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
    let mut resp = begin_success_response(&Id::Null, &mut out);
    resp.buffer().extend_from_slice(b"{\"unwound\":");
    panic!("abort mid-response");
  }));
  assert!(caught.is_err());
  assert_eq!(out, b"keep-me:");
}

#[test]
fn an_empty_result_is_null() {
  let req = br#"{"jsonrpc":"2.0","id":1,"method":"m"}"#;
  let id = match classify(req, &Limits::new()).expect("valid request") {
    Inbound::Single(Message::Request { id, .. }) => id,
    other => panic!("unexpected classification: {other:?}"),
  };

  for filler in [b"".as_slice(), b"   ".as_slice(), b" \t\r\n ".as_slice()] {
    let mut out = b"head:".to_vec();
    let mut resp = begin_success_response(&id, &mut out);
    resp.buffer().extend_from_slice(filler);
    resp.finish();
    assert_eq!(out, br#"head:{"jsonrpc":"2.0","id":1,"result":null}"#);

    let frame = &out[b"head:".len()..];
    match classify(frame, &Limits::new()).expect("valid null response") {
      Inbound::Single(Message::Response {
        outcome: Outcome::Result(raw),
        ..
      }) => assert!(raw.is_null()),
      other => panic!("unexpected response classification: {other:?}"),
    }
  }
}

fn rpc_prefixed_methods_encode_and_round_trip<C: JsonCodec>() {
  struct RpcDiscover;
  impl RpcMethod for RpcDiscover {
    const METHOD: &'static str = "rpc.discover";
    type Params = ();
    type Output = ();
  }

  let mut call_buf = Vec::new();
  encode_call::<RpcDiscover, C>(9, None, &mut call_buf).expect("encodes rpc. call");
  match classify(&call_buf, &Limits::new()).expect("classifies rpc. call") {
    Inbound::Single(Message::Request { id, method, .. }) => {
      assert_eq!(id.as_u64(), Some(9));
      assert!(method.eq_str("rpc.discover"));
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  let mut notif_buf = Vec::new();
  encode_notification::<RpcDiscover, C>(None, &mut notif_buf).expect("encodes rpc. notification");
  match classify(&notif_buf, &Limits::new()).expect("classifies rpc. notification") {
    Inbound::Single(Message::Notification { method, .. }) => {
      assert!(method.eq_str("rpc.discover"));
    }
    other => panic!("unexpected classification: {other:?}"),
  }
}

both_codecs!(rpc_prefixed_methods_encode_and_round_trip);
