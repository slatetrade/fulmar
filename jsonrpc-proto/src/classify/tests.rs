use std::{
  format,
  string::{String, ToString},
  vec::Vec,
};

use serde::de::IgnoredAny;

use super::*;
use crate::{ErrorCode, Id, Limits, debug_probe};

fn classify_default(bytes: &[u8]) -> Result<Inbound<'_>, Refusal> {
  classify(bytes, &Limits::new())
}

fn classify_strict(bytes: &[u8]) -> Result<Inbound<'_>, Refusal> {
  classify(bytes, &Limits::new().with_reject_unknown_members(true))
}

fn element_refusal_cases() -> [(&'static str, Limits, Refusal); 17] {
  let lenient = Limits::new();
  let strict = Limits::new().with_reject_unknown_members(true);
  [
    ("1", lenient, Refusal::NotAnObject),
    (
      r#"{"jsonrpc":"2.0","jsonrpc":"2.0","method":"m"}"#,
      lenient,
      Refusal::RepeatedMember(Member::Jsonrpc),
    ),
    (
      r#"{"jsonrpc":"2.0","method":"m","extra":1}"#,
      strict,
      Refusal::UnknownMember,
    ),
    (r#"{"method":"m"}"#, lenient, Refusal::MissingVersion),
    (
      r#"{"jsonrpc":"1.0","method":"m"}"#,
      lenient,
      Refusal::WrongVersion,
    ),
    (
      r#"{"jsonrpc":"2.0","id":true,"method":"m"}"#,
      lenient,
      Refusal::IdWrongType,
    ),
    (
      r#"{"jsonrpc":"2.0","id":1,"method":"m","result":1}"#,
      lenient,
      Refusal::MethodWithOutcome,
    ),
    (
      r#"{"jsonrpc":"2.0","method":1}"#,
      lenient,
      Refusal::MethodNotString,
    ),
    (
      r#"{"jsonrpc":"2.0","method":"m","params":1}"#,
      lenient,
      Refusal::ParamsNotStructured,
    ),
    (r#"{"jsonrpc":"2.0"}"#, lenient, Refusal::NoMethodNoOutcome),
    (
      r#"{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":1,"message":"m"}}"#,
      lenient,
      Refusal::ResultAndError,
    ),
    (
      r#"{"jsonrpc":"2.0","result":1}"#,
      lenient,
      Refusal::ResponseWithoutId,
    ),
    (
      r#"{"jsonrpc":"2.0","id":1,"error":1}"#,
      lenient,
      Refusal::ErrorNotObject,
    ),
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{"message":"m"}}"#,
      lenient,
      Refusal::ErrorCodeMissing,
    ),
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{"code":1.5,"message":"m"}}"#,
      lenient,
      Refusal::ErrorCodeNotInteger,
    ),
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{"code":1}}"#,
      lenient,
      Refusal::ErrorMessageMissing,
    ),
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":5}}"#,
      lenient,
      Refusal::ErrorMessageNotString,
    ),
  ]
}

#[test]
fn spec_section_7_examples() {
  // Positional calls
  match classify_default(br#"{"jsonrpc": "2.0", "method": "subtract", "params": [42, 23], "id": 1}"#)
    .expect("valid request")
  {
    Inbound::Single(Message::Request { id, method, params }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert!(method.eq_str("subtract"));
      assert_eq!(params.map(|p| p.as_str()), Some("[42, 23]"));
    }
    other => panic!("unexpected classification: {other:?}"),
  }
  match classify_default(br#"{"jsonrpc": "2.0", "method": "subtract", "params": [23, 42], "id": 2}"#)
    .expect("valid request")
  {
    Inbound::Single(Message::Request { id, method, params }) => {
      assert_eq!(id.as_u64(), Some(2));
      assert!(method.eq_str("subtract"));
      assert_eq!(params.map(|p| p.as_str()), Some("[23, 42]"));
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  // Named calls
  for (input, expected_id) in [
    (
      br#"{"jsonrpc": "2.0", "method": "subtract", "params": {"subtrahend": 23, "minuend": 42}, "id": 3}"#.as_slice(),
      3u64,
    ),
    (
      br#"{"jsonrpc": "2.0", "method": "subtract", "params": {"minuend": 42, "subtrahend": 23}, "id": 4}"#.as_slice(),
      4u64,
    ),
  ] {
    match classify_default(input).expect("valid request") {
      Inbound::Single(Message::Request { id, method, params }) => {
        assert_eq!(id.as_u64(), Some(expected_id));
        assert!(method.eq_str("subtract"));
        assert!(params.is_some());
      }
      other => panic!("unexpected classification: {other:?}"),
    }
  }

  // Notifications
  match classify_default(br#"{"jsonrpc": "2.0", "method": "update", "params": [1,2,3,4,5]}"#)
    .expect("valid notification")
  {
    Inbound::Single(Message::Notification { method, params }) => {
      assert!(method.eq_str("update"));
      assert_eq!(params.map(|p| p.as_str()), Some("[1,2,3,4,5]"));
    }
    other => panic!("unexpected classification: {other:?}"),
  }
  match classify_default(br#"{"jsonrpc": "2.0", "method": "foobar"}"#).expect("valid notification") {
    Inbound::Single(Message::Notification { method, params }) => {
      assert!(method.eq_str("foobar"));
      assert!(params.is_none());
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  // Non-existent method request + success/error responses
  match classify_default(br#"{"jsonrpc": "2.0", "method": "foobar", "id": "1"}"#).expect("valid request") {
    Inbound::Single(Message::Request { id: Id::Str(s), method, params }) => {
      assert!(s.eq_str("1"));
      assert!(method.eq_str("foobar"));
      assert!(params.is_none());
    }
    other => panic!("unexpected classification: {other:?}"),
  }
  match classify_default(br#"{"jsonrpc": "2.0", "result": 19, "id": 1}"#).expect("valid response") {
    Inbound::Single(Message::Response {
      id,
      outcome: Outcome::Result(raw),
    }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert_eq!(raw.as_str(), "19");
    }
    other => panic!("unexpected classification: {other:?}"),
  }
  match classify_default(br#"{"jsonrpc": "2.0", "result": -19, "id": 2}"#).expect("valid response") {
    Inbound::Single(Message::Response {
      id,
      outcome: Outcome::Result(raw),
    }) => {
      assert_eq!(id.as_u64(), Some(2));
      assert_eq!(raw.as_str(), "-19");
    }
    other => panic!("unexpected classification: {other:?}"),
  }
  match classify_default(
    br#"{"jsonrpc": "2.0", "error": {"code": -32601, "message": "Method not found"}, "id": "1"}"#,
  )
  .expect("valid error response")
  {
    Inbound::Single(Message::Response {
      id: Id::Str(s),
      outcome: Outcome::Error(err),
    }) => {
      assert!(s.eq_str("1"));
      assert_eq!(err.code(), ErrorCode::METHOD_NOT_FOUND);
      assert!(err.message().eq_str("Method not found"));
      assert!(err.data().is_none());
    }
    other => panic!("unexpected classification: {other:?}"),
  }
  match classify_default(
    br#"{"jsonrpc": "2.0", "error": {"code": -32700, "message": "Parse error"}, "id": null}"#,
  )
  .expect("valid error response")
  {
    Inbound::Single(Message::Response {
      id: Id::Null,
      outcome: Outcome::Error(err),
    }) => {
      assert_eq!(err.code(), ErrorCode::PARSE_ERROR);
      assert!(err.message().eq_str("Parse error"));
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  // Pinned refusals from §7
  assert_eq!(
    classify_default(br#"{"jsonrpc": "2.0", "method": 1, "params": "bar"}"#).unwrap_err(),
    Refusal::MethodNotString
  );
  assert_eq!(classify_default(b"[]").unwrap_err(), Refusal::EmptyBatch);

  match classify_default(b"[1]").expect("batch of invalid element") {
    Inbound::Batch(msgs) => match msgs.as_slice() {
      [Message::Invalid(Refusal::NotAnObject)] => {}
      other => panic!("unexpected batch messages: {other:?}"),
    },
    other => panic!("unexpected classification: {other:?}"),
  }
  match classify_default(b"[1,2,3]").expect("batch of three invalid elements") {
    Inbound::Batch(msgs) => match msgs.as_slice() {
      [
        Message::Invalid(Refusal::NotAnObject),
        Message::Invalid(Refusal::NotAnObject),
        Message::Invalid(Refusal::NotAnObject),
      ] => {}
      other => panic!("unexpected batch messages: {other:?}"),
    },
    other => panic!("unexpected classification: {other:?}"),
  }

  // Batch with mixed valid and invalid requests
  let batch_call = br#"[
    {"jsonrpc": "2.0", "method": "sum", "params": [1,2,4], "id": "1"},
    {"jsonrpc": "2.0", "method": "notify_hello", "params": [7]},
    {"jsonrpc": "2.0", "method": "subtract", "params": [42,23], "id": "2"},
    {"foo": "boo"},
    {"jsonrpc": "2.0", "method": "foo.get", "params": {"name": "myself"}, "id": "5"},
    {"jsonrpc": "2.0", "method": "get_data", "id": "9"}
  ]"#;
  match classify_default(batch_call).expect("valid batch") {
    Inbound::Batch(msgs) => {
      assert_eq!(msgs.len(), 6);
      assert!(matches!(msgs[0], Message::Request { .. }));
      assert!(matches!(msgs[1], Message::Notification { .. }));
      assert!(matches!(msgs[2], Message::Request { .. }));
      assert!(matches!(msgs[3], Message::Invalid(Refusal::MissingVersion)));
      assert!(matches!(msgs[4], Message::Request { .. }));
      assert!(matches!(msgs[5], Message::Request { .. }));
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  // Batch responses
  let batch_response = br#"[
    {"jsonrpc": "2.0", "result": 7, "id": "1"},
    {"jsonrpc": "2.0", "result": 19, "id": "2"},
    {"jsonrpc": "2.0", "error": {"code": -32600, "message": "Invalid Request"}, "id": null},
    {"jsonrpc": "2.0", "error": {"code": -32601, "message": "Method not found"}, "id": "5"},
    {"jsonrpc": "2.0", "result": ["hello", 5], "id": "9"}
  ]"#;
  match classify_default(batch_response).expect("valid batch response") {
    Inbound::Batch(msgs) => {
      assert_eq!(msgs.len(), 5);
      for msg in &msgs {
        assert!(matches!(msg, Message::Response { .. }));
      }
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  // All-notifications batch
  let batch_notifications = br#"[
    {"jsonrpc": "2.0", "method": "notify_sum", "params": [1,2,4]},
    {"jsonrpc": "2.0", "method": "notify_hello", "params": [7]}
  ]"#;
  match classify_default(batch_notifications).expect("valid batch notifications") {
    Inbound::Batch(msgs) => {
      assert_eq!(msgs.len(), 2);
      assert!(matches!(msgs[0], Message::Notification { .. }));
      assert!(matches!(msgs[1], Message::Notification { .. }));
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  // Invalid JSON examples from §7
  for invalid in [
    br#"{"jsonrpc": "2.0", "method": "foobar, "params": "bar", "baz]"#.as_slice(),
    br#"[{"jsonrpc": "2.0", "method": "sum", "params": [1,2,4], "id": "1"},{"jsonrpc": "2.0", "method"}]"#.as_slice(),
  ] {
    match classify_default(invalid).unwrap_err() {
      Refusal::NotJson { line, column } => {
        assert_eq!(line, 1);
        assert!(column >= 1);
      }
      other => panic!("expected NotJson, got {other:?}"),
    }
  }
}

#[test]
fn one_test_per_frame_refusal() {
  assert_eq!(classify_default(b"").unwrap_err(), Refusal::Empty);
  assert_eq!(
    classify_default(b"\xEF\xBB\xBF{}").unwrap_err(),
    Refusal::NotJson { line: 1, column: 1 }
  );
  assert_eq!(
    classify_default(br#"{"jsonrpc":"2.0","method":"m"} x"#).unwrap_err(),
    Refusal::TrailingBytes
  );
  assert_eq!(
    classify_default(b"42").unwrap_err(),
    Refusal::TopLevelScalar
  );
  assert_eq!(classify_default(b"[]").unwrap_err(), Refusal::EmptyBatch);
  let capped = Limits::new().with_max_batch(2);
  assert_eq!(
    classify(b"[1,2,3]", &capped).unwrap_err(),
    Refusal::BatchTooLong { max: 2 }
  );
}

#[test]
fn one_test_per_element_refusal() {
  for (input, limits, expected) in element_refusal_cases() {
    if matches!(expected, Refusal::NotAnObject) {
      let wrapped = format!("[{input}]");
      match classify(wrapped.as_bytes(), &limits).expect("single-element batch classifies") {
        Inbound::Batch(msgs) => assert_eq!(
          msgs.len(),
          1,
          "expected one element for {input}"
        ),
        other => panic!("expected Batch, got {other:?}"),
      }
      if let Inbound::Batch(msgs) = classify(wrapped.as_bytes(), &limits).expect("batch") {
        match &msgs[0] {
          Message::Invalid(refusal) => assert_eq!(*refusal, expected),
          other => panic!("expected Invalid({expected:?}), got {other:?}"),
        }
      }
    } else {
      assert_eq!(
        classify(input.as_bytes(), &limits).unwrap_err(),
        expected,
        "input={input}"
      );
    }
  }
}

#[test]
fn each_element_refusal_inside_a_batch_is_invalid_not_err() {
  for (input, limits, expected) in element_refusal_cases() {
    let wrapped = format!("[{input}]");
    match classify(wrapped.as_bytes(), &limits).expect("batch element refusal stays Ok(Batch)") {
      Inbound::Batch(msgs) => match msgs.as_slice() {
        [Message::Invalid(actual)] => assert_eq!(*actual, expected, "input={input}"),
        other => panic!("expected [Invalid({expected:?})], got {other:?}"),
      },
      other => panic!("expected Batch, got {other:?}"),
    }
  }
}

#[test]
fn precedence_pairs() {
  let lenient = Limits::new();
  let strict = Limits::new().with_reject_unknown_members(true);
  let pairs: [(&str, Limits, Refusal); 17] = [
    // Repeated before Unknown
    (
      r#"{"jsonrpc":"2.0","jsonrpc":"2.0","x":1,"method":"m"}"#,
      strict,
      Refusal::RepeatedMember(Member::Jsonrpc),
    ),
    // Unknown before Missing
    (r#"{"x":1,"method":"m"}"#, strict, Refusal::UnknownMember),
    // Missing before IdWrongType
    (r#"{"id":[],"method":"m"}"#, lenient, Refusal::MissingVersion),
    // Wrong before IdWrongType
    (
      r#"{"jsonrpc":"1.0","id":{},"method":"m"}"#,
      lenient,
      Refusal::WrongVersion,
    ),
    // IdWrongType before MethodWithOutcome
    (
      r#"{"jsonrpc":"2.0","id":true,"method":"m","result":1}"#,
      lenient,
      Refusal::IdWrongType,
    ),
    // MethodWithOutcome before MethodNotString
    (
      r#"{"jsonrpc":"2.0","method":5,"error":{}}"#,
      lenient,
      Refusal::MethodWithOutcome,
    ),
    // MethodNotString before ParamsNotStructured
    (
      r#"{"jsonrpc":"2.0","method":5,"params":1}"#,
      lenient,
      Refusal::MethodNotString,
    ),
    // ResultAndError before ResponseWithoutId
    (
      r#"{"jsonrpc":"2.0","result":1,"error":{"code":1,"message":"m"}}"#,
      lenient,
      Refusal::ResultAndError,
    ),
    // ResponseWithoutId before ErrorNotObject
    (
      r#"{"jsonrpc":"2.0","error":1}"#,
      lenient,
      Refusal::ResponseWithoutId,
    ),
    // ErrorCodeMissing before ErrorMessageNotString
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{"message":5}}"#,
      lenient,
      Refusal::ErrorCodeMissing,
    ),
    // ErrorCodeNotInteger before ErrorMessageMissing
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{"code":1.5}}"#,
      lenient,
      Refusal::ErrorCodeNotInteger,
    ),
    // IdWrongType before NoMethodNoOutcome
    (r#"{"jsonrpc":"2.0","id":true}"#, lenient, Refusal::IdWrongType),
    // NoMethodNoOutcome before ResponseWithoutId
    (r#"{"jsonrpc":"2.0"}"#, lenient, Refusal::NoMethodNoOutcome),
    // Error object: Repeated before Unknown
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"code":2,"x":1,"message":"m"}}"#,
      strict,
      Refusal::RepeatedMember(Member::Code),
    ),
    // Error object: Unknown before ErrorCodeMissing
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{"x":1,"message":"m"}}"#,
      strict,
      Refusal::UnknownMember,
    ),
    // Error object: ErrorCodeMissing before ErrorMessageMissing
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{}}"#,
      lenient,
      Refusal::ErrorCodeMissing,
    ),
    // Error object: ErrorCodeNotInteger before ErrorMessageNotString
    (
      r#"{"jsonrpc":"2.0","id":1,"error":{"code":1.5,"message":5}}"#,
      lenient,
      Refusal::ErrorCodeNotInteger,
    ),
  ];

  for (input, limits, expected) in pairs {
    assert_eq!(
      classify(input.as_bytes(), &limits).unwrap_err(),
      expected,
      "precedence mismatch on {input}"
    );
  }
}

#[test]
fn repeated_member_uses_the_fixed_order() {
  assert_eq!(
    classify_default(br#"{"id":1,"id":2,"jsonrpc":"2.0","jsonrpc":"2.0","method":"m"}"#)
      .unwrap_err(),
    Refusal::RepeatedMember(Member::Jsonrpc)
  );
}

#[test]
fn leniencies() {
  match classify_default(br#"{"jsonrpc":"2.0","id":1,"result":5,"error":null}"#)
    .expect("result with null error")
  {
    Inbound::Single(Message::Response {
      id,
      outcome: Outcome::Result(raw),
    }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert_eq!(raw.as_str(), "5");
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  match classify_default(br#"{"jsonrpc":"2.0","id":1,"result":null,"error":{"code":1,"message":"m"}}"#)
    .expect("null result with error object")
  {
    Inbound::Single(Message::Response {
      id,
      outcome: Outcome::Error(err),
    }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert_eq!(err.code().get(), 1);
      assert!(err.message().eq_str("m"));
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  match classify_default(br#"{"jsonrpc":"2.0","id":1,"result":null,"error":null}"#)
    .expect("both null chooses result(null)")
  {
    Inbound::Single(Message::Response {
      id,
      outcome: Outcome::Result(raw),
    }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert!(raw.is_null());
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  assert_eq!(
    classify_default(br#"{"jsonrpc":"2.0","id":1,"error":null}"#).unwrap_err(),
    Refusal::ErrorNotObject
  );
}

#[test]
fn escaped_spellings() {
  // 1. version "\u0032.0"
  match classify_default(br#"{"jsonrpc":"\u0032.0","method":"m"}"#).expect("escaped version") {
    Inbound::Single(Message::Notification { method, .. }) => assert!(method.eq_str("m")),
    other => panic!("unexpected: {other:?}"),
  }

  // 2. method "eth\u005Fcall"
  match classify_default(br#"{"jsonrpc":"2.0","method":"eth\u005Fcall"}"#).expect("escaped method")
  {
    Inbound::Single(Message::Notification { method, .. }) => assert!(method.eq_str("eth_call")),
    other => panic!("unexpected: {other:?}"),
  }

  // 3. id "a\/b"
  match classify_default(br#"{"jsonrpc":"2.0","id":"a\/b","method":"m"}"#).expect("escaped id") {
    Inbound::Single(Message::Request { id: Id::Str(id), .. }) => assert!(id.eq_str("a/b")),
    other => panic!("unexpected: {other:?}"),
  }

  // 4. error message "x\u00e9"
  match classify_default(br#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"x\u00e9"}}"#)
    .expect("escaped error message")
  {
    Inbound::Single(Message::Response {
      outcome: Outcome::Error(err),
      ..
    }) => {
      assert!(err.message().eq_str("x\u{00e9}"));
    }
    other => panic!("unexpected: {other:?}"),
  }

  // 5. envelope member name "\u006Asonrpc" under both lenient and strict
  let escaped_member = br#"{"\u006Asonrpc":"2.0","method":"m"}"#;
  for res in [
    classify_default(escaped_member),
    classify_strict(escaped_member),
  ] {
    match res.expect("escaped member name is known") {
      Inbound::Single(Message::Notification { method, .. }) => assert!(method.eq_str("m")),
      other => panic!("unexpected: {other:?}"),
    }
  }

  // 6. error object member names "\u0063ode" and "\u006Dessage"
  let escaped_err_members =
    br#"{"jsonrpc":"2.0","id":1,"error":{"\u0063ode":1,"\u006Dessage":"m"}}"#;
  for res in [
    classify_default(escaped_err_members),
    classify_strict(escaped_err_members),
  ] {
    match res.expect("escaped error member names are known") {
      Inbound::Single(Message::Response {
        outcome: Outcome::Error(err),
        ..
      }) => {
        assert_eq!(err.code().get(), 1);
        assert!(err.message().eq_str("m"));
      }
      other => panic!("unexpected: {other:?}"),
    }
  }
}

#[test]
fn lone_surrogates() {
  // In method, id, and message: classifies; eq_str is false; to_str_lossy gives U+FFFD.
  match classify_default(br#"{"jsonrpc":"2.0","method":"\uD800"}"#)
    .expect("lone surrogate in method classifies")
  {
    Inbound::Single(Message::Notification { method, .. }) => {
      assert!(!method.eq_str("\u{FFFD}"));
      assert_eq!(method.to_str_lossy(), "\u{FFFD}");
    }
    other => panic!("unexpected: {other:?}"),
  }

  match classify_default(br#"{"jsonrpc":"2.0","id":"\uD800","method":"m"}"#)
    .expect("lone surrogate in id classifies")
  {
    Inbound::Single(Message::Request { id: Id::Str(s), .. }) => {
      assert!(!s.eq_str("\u{FFFD}"));
      assert_eq!(s.to_str_lossy(), "\u{FFFD}");
    }
    other => panic!("unexpected: {other:?}"),
  }

  match classify_default(br#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"\uD800"}}"#)
    .expect("lone surrogate in error message classifies")
  {
    Inbound::Single(Message::Response {
      outcome: Outcome::Error(err),
      ..
    }) => {
      assert!(!err.message().eq_str("\u{FFFD}"));
      assert_eq!(err.message().to_str_lossy(), "\u{FFFD}");
    }
    other => panic!("unexpected: {other:?}"),
  }

  // As a member name: unknown in envelope, batch element, and error object.
  let env_unknown = br#"{"jsonrpc":"2.0","method":"m","\uD800":1}"#;
  assert!(matches!(
    classify_default(env_unknown),
    Ok(Inbound::Single(Message::Notification { .. }))
  ));
  assert_eq!(classify_strict(env_unknown).unwrap_err(), Refusal::UnknownMember);

  let batch_unknown = br#"[{"jsonrpc":"2.0","method":"m","\uD800":1}]"#;
  assert!(matches!(
    classify_default(batch_unknown),
    Ok(Inbound::Batch(_))
  ));
  match classify_strict(batch_unknown).expect("batch wrapper ok") {
    Inbound::Batch(msgs) => match msgs.as_slice() {
      [Message::Invalid(Refusal::UnknownMember)] => {}
      other => panic!("expected [Invalid(UnknownMember)], got {other:?}"),
    },
    other => panic!("unexpected: {other:?}"),
  }

  let err_unknown = br#"{"jsonrpc":"2.0","id":1,"error":{"code":1,"message":"m","\uD800":1}}"#;
  assert!(matches!(
    classify_default(err_unknown),
    Ok(Inbound::Single(Message::Response { .. }))
  ));
  assert_eq!(classify_strict(err_unknown).unwrap_err(), Refusal::UnknownMember);
}

#[test]
fn number_edges() {
  for (token, expected_u64) in [
    ("-0", None),
    ("1.0", None),
    ("1e0", None),
    ("18446744073709551615", Some(u64::MAX)),
    ("18446744073709551616", None),
  ] {
    let input = format!(r#"{{"jsonrpc":"2.0","id":{token},"method":"m"}}"#);
    match classify_default(input.as_bytes()).expect("numeric id accepted") {
      Inbound::Single(Message::Request {
        id: Id::Number(num),
        ..
      }) => {
        assert_eq!(num.as_str(), token);
        assert_eq!(num.as_u64(), expected_u64);
      }
      other => panic!("unexpected for id {token}: {other:?}"),
    }
  }

  match classify_default(
    br#"{"jsonrpc":"2.0","id":1,"error":{"code":-9223372036854775808,"message":"m"}}"#,
  )
  .expect("i64::MIN code accepted")
  {
    Inbound::Single(Message::Response {
      outcome: Outcome::Error(err),
      ..
    }) => assert_eq!(err.code().get(), i64::MIN),
    other => panic!("unexpected: {other:?}"),
  }

  assert_eq!(
    classify_default(
      br#"{"jsonrpc":"2.0","id":1,"error":{"code":9223372036854775808,"message":"m"}}"#,
    )
    .unwrap_err(),
    Refusal::ErrorCodeNotInteger
  );

  match classify_default(br#"{"jsonrpc":"2.0","id":1,"error":{"code":-0,"message":"m"}}"#)
    .expect("-0 code accepted")
  {
    Inbound::Single(Message::Response {
      outcome: Outcome::Error(err),
      ..
    }) => assert_eq!(err.code().get(), 0),
    other => panic!("unexpected: {other:?}"),
  }

  assert_eq!(
    classify_default(br#"{"jsonrpc":"2.0","id":1,"error":{"code":1.0,"message":"m"}}"#)
      .unwrap_err(),
    Refusal::ErrorCodeNotInteger
  );
}

#[test]
fn private_tokens_in_payloads_are_payload() {
  for payload in [
    br#"{"jsonrpc":"2.0","id":1,"result":{"$serde_json::private::RawValue":1}}"#.as_slice(),
    br#"{"jsonrpc":"2.0","id":1,"result":{"$serde_json::private::Number":1}}"#.as_slice(),
  ] {
    assert!(matches!(
      classify_default(payload),
      Ok(Inbound::Single(Message::Response { .. }))
    ));
    let wrapped = format!(
      "[{}]",
      core::str::from_utf8(payload).expect("utf-8 test literal")
    );
    match classify_default(wrapped.as_bytes()).expect("batch classifies") {
      Inbound::Batch(msgs) => match msgs.as_slice() {
        [Message::Response { .. }] => {}
        other => panic!("expected [Response], got {other:?}"),
      },
      other => panic!("unexpected: {other:?}"),
    }
  }

  let escaped_private = br#"[{"\u0024serde_json::private::Number":"1"}]"#;
  match classify_default(escaped_private).expect("batch classifies") {
    Inbound::Batch(msgs) => match msgs.as_slice() {
      [Message::Invalid(Refusal::MissingVersion)] => {}
      other => panic!("expected [Invalid(MissingVersion)], got {other:?}"),
    },
    other => panic!("unexpected: {other:?}"),
  }
}

#[test]
#[cfg_attr(miri, ignore = "100 000 levels is minutes under miri")]
fn deep_result_classifies() {
  let prefix = br#"{"jsonrpc":"2.0","id":1,"result":"#;
  let mut buf = Vec::with_capacity(prefix.len() + 200_000 + 1);
  buf.extend_from_slice(prefix);
  buf.resize(buf.len() + 100_000, b'[');
  buf.resize(buf.len() + 100_000, b']');
  buf.push(b'}');

  match classify_default(&buf).expect("deep result classifies cleanly") {
    Inbound::Single(Message::Response {
      id,
      outcome: Outcome::Result(raw),
    }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert_eq!(raw.len(), 200_000);
    }
    other => panic!("unexpected: {other:?}"),
  }
}

#[test]
fn frame_edges() {
  for empty in [
    b"".as_slice(),
    b" \t\n\r".as_slice(),
  ] {
    assert_eq!(classify_default(empty).unwrap_err(), Refusal::Empty);
  }
  // 0x0C (form feed) is not JSON whitespace.
  assert!(matches!(
    classify_default(b"\x0C").unwrap_err(),
    Refusal::NotJson { line: 1, column: 1 }
  ));

  assert_eq!(
    classify_default(b"\xEF\xBB\xBF{}").unwrap_err(),
    Refusal::NotJson { line: 1, column: 1 }
  );
  assert_eq!(
    classify_default(br#"{"jsonrpc":"2.0","method":"m"} x"#).unwrap_err(),
    Refusal::TrailingBytes
  );
  assert!(matches!(
    classify_default(br#"{"jsonrpc":"2.0","method":"m"} "#.iter().copied().chain([0xFF]).collect::<Vec<u8>>().as_slice())
      .unwrap_err(),
    Refusal::NotJson { line: 1, column: 32 }
  ));
}

#[test]
fn walker_owned_grammar() {
  let not_json_inputs = [
    // Envelope grammar failures
    r#"{"jsonrpc":"2.0","method":"m",}"#,
    r#"{,"jsonrpc":"2.0"}"#,
    r#"{"jsonrpc":"2.0" "method":"m"}"#,
    r#"{"jsonrpc" "2.0"}"#,
    r#"{"jsonrpc":}"#,
    r#"{jsonrpc:"2.0"}"#,
    r#"{1:2}"#,
    r#"{"jsonrpc":"2.0"]"#,
    r#"{"#,
    r#"{"jsonrpc""#,
    r#"{"jsonrpc":"#,
    r#"{"jsonrpc":"2.0""#,
    r#"{"jsonrpc":"2.0","#,
    // Batch grammar failures
    r#"[{"jsonrpc":"2.0","method":"m"},]"#,
    r#"[{"jsonrpc":"2.0","method":"m",}]"#,
    r#"[,1]"#,
    r#"[1 2]"#,
    r#"[{} {}]"#,
    r#"[1}"#,
    r#"["#,
    r#"[1"#,
    r#"[1,"#,
    // Error-object grammar failures
    r#"{"jsonrpc":"2.0","id":1,"error":{"code":1,}}"#,
    r#"{"jsonrpc":"2.0","id":1,"error":{"code":1 "message":"m"}}"#,
    r#"{"jsonrpc":"2.0","id":1,"error":{"code":1]"#,
  ];

  for input in not_json_inputs {
    assert!(
      matches!(classify_default(input.as_bytes()), Err(Refusal::NotJson { .. })),
      "expected NotJson on {input}"
    );
  }

  assert_eq!(classify_default(b"{}").unwrap_err(), Refusal::MissingVersion);
  match classify_default(b"[{}]").expect("batch classifies") {
    Inbound::Batch(msgs) => match msgs.as_slice() {
      [Message::Invalid(Refusal::MissingVersion)] => {}
      other => panic!("expected [Invalid(MissingVersion)], got {other:?}"),
    },
    other => panic!("unexpected: {other:?}"),
  }
  assert_eq!(
    classify_default(br#"{"jsonrpc":"2.0","id":1,"error":{}}"#).unwrap_err(),
    Refusal::ErrorCodeMissing
  );

  let padded = b" \t\r\n{ \"jsonrpc\" : \"2.0\" , \"id\" : 1 , \"result\" : 5 , \"error\" : null }\n";
  match classify_default(padded).expect("whitespace-padded response classifies") {
    Inbound::Single(Message::Response {
      id,
      outcome: Outcome::Result(raw),
    }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert_eq!(raw.as_str(), "5");
    }
    other => panic!("unexpected: {other:?}"),
  }

  match classify_default(br#"[ {"jsonrpc":"2.0","method":"m"} , 1 ]"#).expect("batch classifies") {
    Inbound::Batch(msgs) => match msgs.as_slice() {
      [
        Message::Notification { method, params: None },
        Message::Invalid(Refusal::NotAnObject),
      ] => assert!(method.eq_str("m")),
      other => panic!("unexpected batch: {other:?}"),
    },
    other => panic!("unexpected: {other:?}"),
  }

  match classify_default(br#"{"jsonrpc":"2.0","id":1,"error": { "code" : 1 , "message" : "m" } }"#)
    .expect("spaced error classifies")
  {
    Inbound::Single(Message::Response {
      id,
      outcome: Outcome::Error(err),
    }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert_eq!(err.code().get(), 1);
      assert!(err.message().eq_str("m"));
    }
    other => panic!("unexpected: {other:?}"),
  }

  // Scalar path
  assert_eq!(classify_default(b"1").unwrap_err(), Refusal::TopLevelScalar);
  for trailing in [b"1x".as_slice(), br#""a" 1"#.as_slice(), b"[] x".as_slice()] {
    assert_eq!(
      classify_default(trailing).unwrap_err(),
      Refusal::TrailingBytes,
      "input={trailing:?}"
    );
  }
  assert!(matches!(
    classify_default(b"tru").unwrap_err(),
    Refusal::NotJson { .. }
  ));
}

#[test]
fn serde_json_stream_contract() {
  for (input, expected_len) in [("1,", 1), ("1}", 1), ("1]", 1), ("null,", 4)] {
    let mut stream = serde_json::Deserializer::from_str(input).into_iter::<IgnoredAny>();
    assert!(matches!(stream.next(), Some(Ok(IgnoredAny))), "input={input}");
    assert_eq!(stream.byte_offset(), expected_len, "input={input}");
  }

  let mut err_stream = serde_json::Deserializer::from_str("1x").into_iter::<IgnoredAny>();
  assert!(matches!(err_stream.next(), Some(Err(_))));

  let mut ws_stream = serde_json::Deserializer::from_str("  ").into_iter::<IgnoredAny>();
  assert!(ws_stream.next().is_none());
}

#[test]
fn invalid_utf8_beats_an_earlier_syntax_error() {
  let mut bytes = Vec::from(br#"{"a" 1,"b":""#.as_slice());
  let bad_col = bytes.len() + 1;
  bytes.push(0xFF);
  bytes.extend_from_slice(br#""}"#);

  assert_eq!(
    classify_default(&bytes).unwrap_err(),
    Refusal::NotJson {
      line: 1,
      column: bad_col,
    }
  );
}

#[test]
fn member_names_are_case_sensitive() {
  let input = br#"{"Jsonrpc":"2.0","method":"m"}"#;
  assert_eq!(classify_default(input).unwrap_err(), Refusal::MissingVersion);
  assert_eq!(classify_strict(input).unwrap_err(), Refusal::UnknownMember);
}

#[test]
fn batch_counts() {
  let make_batch = |count: usize, suffix: &str| -> Vec<u8> {
    let mut s = String::from("[");
    for idx in 0..count {
      if idx > 0 {
        s.push(',');
      }
      if idx + 1 == count && !suffix.is_empty() {
        s.push_str(suffix);
      } else {
        s.push_str(r#"{"jsonrpc":"2.0","method":"m"}"#);
      }
    }
    s.push(']');
    s.into_bytes()
  };

  let at_limit = make_batch(128, "");
  match classify_default(&at_limit).expect("128 elements accepted") {
    Inbound::Batch(msgs) => assert_eq!(msgs.len(), 128),
    other => panic!("unexpected: {other:?}"),
  }

  let over_limit = make_batch(129, "");
  assert_eq!(
    classify_default(&over_limit).unwrap_err(),
    Refusal::BatchTooLong { max: 128 }
  );

  let over_limit_bad_last = make_batch(129, r#"{"jsonrpc":"#);
  assert!(matches!(
    classify_default(&over_limit_bad_last).unwrap_err(),
    Refusal::NotJson { .. }
  ));
}

#[test]
fn batch_vector_capacity_is_bounded() {
  let make_repeated = |count: usize, elem: &str, trailer: &str| -> Vec<u8> {
    let mut s = String::from("[");
    for idx in 0..count {
      if idx > 0 {
        s.push(',');
      }
      s.push_str(elem);
    }
    s.push(']');
    s.push_str(trailer);
    s.into_bytes()
  };

  for max in [17usize, 65] {
    let limits = Limits::new().with_max_batch(max);

    let objects = make_repeated(max, r#"{"jsonrpc":"2.0","method":"m"}"#, "");
    match classify(&objects, &limits).expect("batch at max accepted") {
      Inbound::Batch(msgs) => {
        assert_eq!(msgs.len(), max);
        assert!(msgs.capacity() <= max);
      }
      other => panic!("unexpected: {other:?}"),
    }

    let scalars = make_repeated(max, "1", "");
    match classify(&scalars, &limits).expect("non-object batch at max accepted") {
      Inbound::Batch(msgs) => {
        assert_eq!(msgs.len(), max);
        assert!(msgs.capacity() <= max);
        assert!(msgs.iter().all(|m| matches!(m, Message::Invalid(Refusal::NotAnObject))));
      }
      other => panic!("unexpected: {other:?}"),
    }

    let over = make_repeated(max + 1, r#"{"jsonrpc":"2.0","method":"m"}"#, "");
    assert_eq!(classify(&over, &limits).unwrap_err(), Refusal::BatchTooLong { max });

    let trailing_at_max = make_repeated(max, r#"{"jsonrpc":"2.0","method":"m"}"#, " x");
    assert_eq!(classify(&trailing_at_max, &limits).unwrap_err(), Refusal::TrailingBytes);

    let trailing_over = make_repeated(max + 1, r#"{"jsonrpc":"2.0","method":"m"}"#, " x");
    assert_eq!(classify(&trailing_over, &limits).unwrap_err(), Refusal::TrailingBytes);

    let mut malformed_tail = make_repeated(max, r#"{"jsonrpc":"2.0","method":"m"}"#, "");
    malformed_tail.pop();
    malformed_tail.extend_from_slice(br#",{"jsonrpc":"#);
    assert!(matches!(
      classify(&malformed_tail, &limits).unwrap_err(),
      Refusal::NotJson { .. }
    ));
  }

  let zero_limits = Limits::new().with_max_batch(0);
  let one = make_repeated(1, r#"{"jsonrpc":"2.0","method":"m"}"#, "");
  assert_eq!(
    classify(&one, &zero_limits).unwrap_err(),
    Refusal::BatchTooLong { max: 0 }
  );
  let one_trailing = make_repeated(1, r#"{"jsonrpc":"2.0","method":"m"}"#, " x");
  assert_eq!(
    classify(&one_trailing, &zero_limits).unwrap_err(),
    Refusal::TrailingBytes
  );
}

#[test]
fn a_response_ignores_params() {
  match classify_default(br#"{"jsonrpc":"2.0","id":1,"result":42,"params":5}"#)
    .expect("response ignores params per R-A11")
  {
    Inbound::Single(Message::Response {
      id,
      outcome: Outcome::Result(raw),
    }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert_eq!(raw.as_str(), "42");
    }
    other => panic!("unexpected: {other:?}"),
  }
}

#[test]
fn redaction() {
  // Markers in id, method, params, result, error.message, and error.data.
  let err_input =
    br#"{"jsonrpc":"2.0","id":"ID_SECRET_1","error":{"code":1,"message":"MSG_SECRET_1","data":{"k":"DATA_SECRET_1"}}}"#;
  let inbound_err = classify_default(err_input).expect("error response");
  debug_probe::assert_withholds_all(
    &inbound_err,
    err_input,
    &["ID_SECRET_1", "MSG_SECRET_1", "DATA_SECRET_1"],
  );
  if let Inbound::Single(ref msg @ Message::Response {
    outcome: Outcome::Error(ref err),
    ..
  }) = inbound_err
  {
    debug_probe::assert_withholds_all(msg, err_input, &["ID_SECRET_1", "MSG_SECRET_1", "DATA_SECRET_1"]);
    debug_probe::assert_withholds_all(err, err_input, &["MSG_SECRET_1", "DATA_SECRET_1"]);
    let displayed = err.to_string();
    assert!(!displayed.contains("MSG_SECRET_1"));
    assert!(!displayed.contains("DATA_SECRET_1"));
  } else {
    panic!("expected single error response");
  }

  let req_input =
    br#"{"jsonrpc":"2.0","id":"REQ_ID_SECRET","method":"METHOD_SECRET","params":["PARAM_SECRET"]}"#;
  let inbound_req = classify_default(req_input).expect("request");
  debug_probe::assert_withholds_all(
    &inbound_req,
    req_input,
    &["REQ_ID_SECRET", "METHOD_SECRET", "PARAM_SECRET"],
  );
  if let Inbound::Single(ref msg) = inbound_req {
    debug_probe::assert_withholds_all(
      msg,
      req_input,
      &["REQ_ID_SECRET", "METHOD_SECRET", "PARAM_SECRET"],
    );
  }

  let res_input = br#"{"jsonrpc":"2.0","id":"RES_ID_SECRET","result":{"secret":"RESULT_SECRET"}}"#;
  let inbound_res = classify_default(res_input).expect("response");
  debug_probe::assert_withholds_all(&inbound_res, res_input, &["RES_ID_SECRET", "RESULT_SECRET"]);

  let refusal_input = br#"{"jsonrpc":"2.0","method":"NOT_LEAKED_METHOD","unknown":"LEAK_CHECK"}"#;
  let refusal = classify_strict(refusal_input).unwrap_err();
  debug_probe::assert_withholds_all(&refusal, refusal_input, &["NOT_LEAKED_METHOD", "LEAK_CHECK"]);
  let refusal_display = refusal.to_string();
  assert!(!refusal_display.contains("NOT_LEAKED_METHOD"));
  assert!(!refusal_display.contains("LEAK_CHECK"));
}

#[test]
fn rpc_prefixed_methods_are_accepted_as_documented() {
  let req = br#"{"jsonrpc":"2.0","id":1,"method":"rpc.discover"}"#;
  match classify_default(req).expect("rpc. request accepted") {
    Inbound::Single(Message::Request { id, method, params }) => {
      assert_eq!(id.as_u64(), Some(1));
      assert!(method.eq_str("rpc.discover"));
      assert!(params.is_none());
    }
    other => panic!("unexpected classification: {other:?}"),
  }

  let notif = br#"{"jsonrpc":"2.0","method":"rpc.ping"}"#;
  match classify_default(notif).expect("rpc. notification accepted") {
    Inbound::Single(Message::Notification { method, params }) => {
      assert!(method.eq_str("rpc.ping"));
      assert!(params.is_none());
    }
    other => panic!("unexpected classification: {other:?}"),
  }
}
