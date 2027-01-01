#![cfg(any(feature = "std", feature = "alloc"))]

#[macro_use]
mod common;

use jsonrpc_proto::{
  Category, JsonCodec, Limits, Refusal, Reply, ResponseError, RpcMethod, decode_http_response,
  decode_notification_reply, decode_response,
};

struct GetU64;

impl RpcMethod for GetU64 {
  const METHOD: &'static str = "get_u64";
  type Params = ();
  type Output = u64;
}

struct GetValue;

impl RpcMethod for GetValue {
  const METHOD: &'static str = "get_value";
  type Params = ();
  type Output = serde_json::Value;
}

struct GetString;

impl RpcMethod for GetString {
  const METHOD: &'static str = "get_string";
  type Params = ();
  type Output = String;
}

fn each_row_of_the_table<C: JsonCodec>() {
  let limits = Limits::new();

  // Empty or whitespace -> Empty
  assert!(matches!(
    decode_response::<GetU64, C>(7, b"", &limits).unwrap_err(),
    ResponseError::Empty
  ));
  assert!(matches!(
    decode_response::<GetU64, C>(7, b" \t\r\n", &limits).unwrap_err(),
    ResponseError::Empty
  ));

  // Frame refusal -> Refused
  assert!(matches!(
    decode_response::<GetU64, C>(7, b"{}", &limits).unwrap_err(),
    ResponseError::Refused(Refusal::MissingVersion)
  ));

  // Batch -> UnexpectedBatch
  assert!(matches!(
    decode_response::<GetU64, C>(7, br#"[{"jsonrpc":"2.0","id":7,"result":1}]"#, &limits)
      .unwrap_err(),
    ResponseError::UnexpectedBatch
  ));

  // Request / notification -> NotAResponse
  assert!(matches!(
    decode_response::<GetU64, C>(7, br#"{"jsonrpc":"2.0","id":7,"method":"m"}"#, &limits)
      .unwrap_err(),
    ResponseError::NotAResponse
  ));
  assert!(matches!(
    decode_response::<GetU64, C>(7, br#"{"jsonrpc":"2.0","method":"m"}"#, &limits).unwrap_err(),
    ResponseError::NotAResponse
  ));

  // Matching id + result -> Result
  match decode_response::<GetU64, C>(7, br#"{"jsonrpc":"2.0","id":7,"result":42}"#, &limits)
    .expect("matching result decodes")
  {
    Reply::Result(v) => assert_eq!(v, 42),
    other => panic!("unexpected reply: {other:?}"),
  }

  // Matching id + error -> Error { correlated: true }
  match decode_response::<GetU64, C>(
    7,
    br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"not found"}}"#,
    &limits,
  )
  .expect("correlated error")
  {
    Reply::Error { error, correlated } => {
      assert!(correlated);
      assert_eq!(error.code().get(), -32601);
      assert!(error.message().eq_str("not found"));
    }
    other => panic!("unexpected reply: {other:?}"),
  }

  // null id + error -> Error { correlated: false }
  match decode_response::<GetU64, C>(
    7,
    br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"bad"}}"#,
    &limits,
  )
  .expect("uncorrelated null-id error")
  {
    Reply::Error { error, correlated } => {
      assert!(!correlated);
      assert_eq!(error.code().get(), -32600);
    }
    other => panic!("unexpected reply: {other:?}"),
  }

  // null id + result -> IdMismatch
  assert!(matches!(
    decode_response::<GetU64, C>(7, br#"{"jsonrpc":"2.0","id":null,"result":42}"#, &limits)
      .unwrap_err(),
    ResponseError::IdMismatch
  ));

  // Wrong / non-canonical ids against 7 -> IdMismatch
  for body in [
    br#"{"jsonrpc":"2.0","id":8,"result":42}"#.as_slice(),
    br#"{"jsonrpc":"2.0","id":"7","result":42}"#.as_slice(),
    br#"{"jsonrpc":"2.0","id":7.0,"result":42}"#.as_slice(),
  ] {
    assert!(
      matches!(
        decode_response::<GetU64, C>(7, body, &limits).unwrap_err(),
        ResponseError::IdMismatch
      ),
      "expected IdMismatch for {:?}",
      core::str::from_utf8(body)
    );
  }
}

both_codecs!(each_row_of_the_table);

fn decode_failure_is_decode<C: JsonCodec>() {
  let err = decode_response::<GetU64, C>(
    7,
    br#"{"jsonrpc":"2.0","id":7,"result":"x"}"#,
    &Limits::new(),
  )
  .unwrap_err();
  match err {
    ResponseError::Decode(decode_err) => assert_eq!(decode_err.category(), Category::Data),
    other => panic!("expected Decode, got {other:?}"),
  }
}

both_codecs!(decode_failure_is_decode);

fn deep_result_typed_decode_fails_cleanly_impl<C: JsonCodec>() {
  let prefix = br#"{"jsonrpc":"2.0","id":1,"result":"#;
  let mut buf = Vec::with_capacity(prefix.len() + 200_000 + 1);
  buf.extend_from_slice(prefix);
  buf.resize(buf.len() + 100_000, b'[');
  buf.resize(buf.len() + 100_000, b']');
  buf.push(b'}');

  let err = decode_response::<GetValue, C>(1, &buf, &Limits::new()).unwrap_err();
  match err {
    ResponseError::Decode(decode_err) => assert_eq!(decode_err.category(), Category::Syntax),
    other => panic!("expected Decode(Syntax), got {other:?}"),
  }
}

mod deep_result_typed_decode_fails_cleanly {
  #[test]
  #[cfg_attr(miri, ignore = "100 000 levels is minutes under miri")]
  fn serde_json() {
    super::deep_result_typed_decode_fails_cleanly_impl::<jsonrpc_proto::SerdeJson>();
  }

  #[test]
  #[cfg_attr(miri, ignore = "100 000 levels is minutes under miri")]
  fn refusing() {
    super::deep_result_typed_decode_fails_cleanly_impl::<crate::common::refusing::RefusingSerdeJson>(
    );
  }
}

#[test]
fn notification_reply() {
  assert!(decode_notification_reply(b"").is_ok());
  assert!(decode_notification_reply(b"\n").is_ok());
  assert!(decode_notification_reply(b" \t\r\n").is_ok());
  assert!(matches!(
    decode_notification_reply(b"{}").unwrap_err(),
    ResponseError::UnexpectedBody
  ));
  assert!(matches!(
    decode_notification_reply(b"\x0C").unwrap_err(),
    ResponseError::UnexpectedBody
  ));
}

fn http_non_2xx<C: JsonCodec>() {
  let limits = Limits::new();

  // 429 with error body -> error: Some(_)
  let body_429 = br#"{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"slow down"}}"#;
  match decode_http_response::<GetU64, C>(429, body_429, 7, &limits).unwrap_err() {
    ResponseError::Http {
      status,
      error: Some(err),
      body_len,
    } => {
      assert_eq!(status, 429);
      assert_eq!(err.code().get(), -32000);
      assert_eq!(body_len, body_429.len());
    }
    other => panic!("expected Http with Some(error), got {other:?}"),
  }

  // 500 with 65537-byte valid error body -> error: None, exact body_len
  let base_err = br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32000,"message":"too big"}}"#;
  let mut big_body = Vec::with_capacity(65_537);
  big_body.extend_from_slice(base_err);
  big_body.resize(65_537, b' ');
  match decode_http_response::<GetU64, C>(500, &big_body, 7, &limits).unwrap_err() {
    ResponseError::Http {
      status,
      error,
      body_len,
    } => {
      assert_eq!(status, 500);
      assert!(error.is_none());
      assert_eq!(body_len, 65_537);
    }
    other => panic!("expected Http with None, got {other:?}"),
  }

  // 500 with HTML -> error: None
  let html = b"<html><body>500</body></html>";
  match decode_http_response::<GetU64, C>(500, html, 7, &limits).unwrap_err() {
    ResponseError::Http {
      status,
      error,
      body_len,
    } => {
      assert_eq!(status, 500);
      assert!(error.is_none());
      assert_eq!(body_len, html.len());
    }
    other => panic!("expected Http with None, got {other:?}"),
  }

  // 204 with empty body on a call -> Empty
  assert!(matches!(
    decode_http_response::<GetU64, C>(204, b"", 7, &limits).unwrap_err(),
    ResponseError::Empty
  ));
}

both_codecs!(http_non_2xx);

fn response_error_display_redacts<C: JsonCodec>() {
  let limits = Limits::new();
  let secret_body = br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"SECRET-MSG","data":{"k":"SECRET-DATA"}}}"#;
  let err = decode_http_response::<GetU64, C>(429, secret_body, 7, &limits).unwrap_err();
  for rendered in [err.to_string(), format!("{err:?}"), format!("{err:#?}")] {
    assert!(!rendered.contains("SECRET-MSG"), "leaked in {rendered}");
    assert!(!rendered.contains("SECRET-DATA"), "leaked in {rendered}");
  }

  let html_err =
    decode_http_response::<GetU64, C>(500, b"<html>HTML-SECRET</html>", 7, &limits).unwrap_err();
  for rendered in [
    html_err.to_string(),
    format!("{html_err:?}"),
    format!("{html_err:#?}"),
  ] {
    assert!(!rendered.contains("HTML-SECRET"), "leaked in {rendered}");
  }
}

both_codecs!(response_error_display_redacts);

fn reply_debug_redacts<C: JsonCodec>() {
  let limits = Limits::new();
  let secret_body = br#"{"jsonrpc":"2.0","id":7,"result":"REPLY-SECRET-VAL"}"#;
  let reply = decode_response::<GetString, C>(7, secret_body, &limits).expect("decodes");
  match &reply {
    Reply::Result(s) => assert_eq!(s, "REPLY-SECRET-VAL"),
    other => panic!("expected Result, got {other:?}"),
  }
  for rendered in [format!("{reply:?}"), format!("{reply:#?}")] {
    assert!(!rendered.contains("REPLY-SECRET-VAL"), "leaked: {rendered}");
    assert_eq!(rendered, "Reply::Result(..)");
  }

  let err_body =
    br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"REPLY-ERR-MSG","data":"REPLY-ERR-DATA"}}"#;
  let err_reply = decode_response::<GetString, C>(7, err_body, &limits).expect("decodes error");
  for rendered in [format!("{err_reply:?}"), format!("{err_reply:#?}")] {
    assert!(!rendered.contains("REPLY-ERR-MSG"), "leaked: {rendered}");
    assert!(!rendered.contains("REPLY-ERR-DATA"), "leaked: {rendered}");
  }

  // Verify no `T: Debug` bound is required.
  struct NoDebug;
  let no_debug_reply: Reply<'_, NoDebug> = Reply::Result(NoDebug);
  assert_eq!(format!("{no_debug_reply:?}"), "Reply::Result(..)");
}

both_codecs!(reply_debug_redacts);

fn error_object_data_as_decodes_some_none_and_mismatch<C: JsonCodec>() {
  #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
  struct Detail<'a> {
    detail: &'a str,
    retry_ms: u32,
  }

  let limits = Limits::new();

  // 1. Present `data` decodes into `Ok(Some(T))`.
  let with_data = br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"oops","data":{"detail":"busy","retry_ms":50}}}"#;
  match decode_response::<GetU64, C>(7, with_data, &limits).expect("decodes error") {
    Reply::Error { error, correlated } => {
      assert!(correlated);
      assert_eq!(
        error.data_as::<Detail<'_>, C>().expect("valid data"),
        Some(Detail {
          detail: "busy",
          retry_ms: 50,
        })
      );
    }
    other => panic!("expected Reply::Error, got {other:?}"),
  }

  // 2. Omitted `data` returns `Ok(None)`.
  let without_data = br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32601,"message":"missing"}}"#;
  match decode_response::<GetU64, C>(7, without_data, &limits).expect("decodes error") {
    Reply::Error { error, .. } => {
      assert_eq!(error.data_as::<Detail<'_>, C>().expect("none data"), None);
    }
    other => panic!("expected Reply::Error, got {other:?}"),
  }

  // 3. Wrong shape in `data` surfaces `Err(DecodeError)` with `Category::Data`.
  let bad_data =
    br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"oops","data":"not-a-struct"}}"#;
  match decode_response::<GetU64, C>(7, bad_data, &limits).expect("decodes error") {
    Reply::Error { error, .. } => {
      let err = error
        .data_as::<Detail<'_>, C>()
        .expect_err("type mismatch must fail");
      assert_eq!(err.category(), Category::Data);
    }
    other => panic!("expected Reply::Error, got {other:?}"),
  }
}

both_codecs!(error_object_data_as_decodes_some_none_and_mismatch);

fn http_non_2xx_custom_max_error_body_boundary<C: JsonCodec>() {
  let body = br#"{"jsonrpc":"2.0","id":7,"error":{"code":-32005,"message":"limited"}}"#;
  let exact = body.len();

  // Exact boundary (`body.len() == max_error_body`): parsed into `Some(error)`.
  match decode_http_response::<GetU64, C>(502, body, 7, &Limits::new().with_max_error_body(exact))
    .unwrap_err()
  {
    ResponseError::Http {
      status,
      error: Some(err),
      body_len,
    } => {
      assert_eq!(status, 502);
      assert_eq!(err.code().get(), -32005);
      assert_eq!(body_len, exact);
    }
    other => panic!("expected Http with Some(error) at exact boundary, got {other:?}"),
  }

  // One byte over (`max_error_body = exact - 1`) and zero (`max_error_body = 0`): `error: None`.
  for limit in [exact - 1, 0] {
    match decode_http_response::<GetU64, C>(502, body, 7, &Limits::new().with_max_error_body(limit))
      .unwrap_err()
    {
      ResponseError::Http {
        status,
        error,
        body_len,
      } => {
        assert_eq!(status, 502);
        assert!(
          error.is_none(),
          "body of {exact} bytes must not be parsed under limit {limit}"
        );
        assert_eq!(body_len, exact);
      }
      other => panic!("expected Http with None under limit {limit}, got {other:?}"),
    }
  }
}

both_codecs!(http_non_2xx_custom_max_error_body_boundary);
